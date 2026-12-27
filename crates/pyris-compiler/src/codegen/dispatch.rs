//! Route dispatch codegen: static O(1) switch tables, Segment Trie emission, and `fetch()` assembly.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ir::{AppIR, HttpMethod, RouteEntry};
use crate::jsx_aot::{self, JsxContext, JsxRendererMw};
use crate::trie::{TrieNode, TrieParam, TrieRoute, emit_trie};

use super::{
    ChainPool, FusedHeaderPool, build_route_chain, group_same_pattern_dynamic,
    normalized_static_key,
};
use super::analysis::{
    RuntimeFeatures, can_fuse_404_middlewares, can_inline_not_found, can_inline_not_found_body,
    can_inline_not_found_for_explicit_call, can_inline_on_error, find_disjoint_fusable_404_mws,
};
use super::inliner::{
    InlineKind, InlineResponse, InlinedStep, resolve_mw_var_placeholders,
    resolve_mw_var_placeholders_in_response, try_inline_dynamic_parts_full,
};
use super::middleware_fusion::{
    CacheMw, CompressMw, CorsMw, CorsOrigin, CsrfGuard, CustomMwStep, CustomPostStep, EtagMw,
    Ip4Rule, IpRestrictionGuard, JwtAuthGuard, JwtAuthKind, LanguageDetectorMw, LoggerMw,
    MethodOverrideMode, MountMw, OfficialMwBindings, PrettyJsonMw, RequestIdMw, SomeBranch,
    StaticHeaderMw, TimingMw, TrailingSlashKind, TrailingSlashMw, collect_official_mw_bindings,
    extract_static_header_middleware, fuse_static_mws_headers, sha1_hex,
};

fn format_cache_call_args(ca: &CacheMw) -> (&'static str, String) {
    let fn_name = if ca.log_not_available {
        "__pyris_cache_w"
    } else {
        "__pyris_cache"
    };
    let name_s = format!("{:?}", ca.cache_name);
    let wait_s = if ca.wait { "true" } else { "false" };
    let cc_s = if ca.cache_control.is_empty() {
        "null".to_string()
    } else {
        let items: Vec<String> = ca
            .cache_control
            .iter()
            .map(|(k, v)| match v {
                Some(val) => format!("[{k:?}, {val:?}]"),
                None => format!("[{k:?}]"),
            })
            .collect();
        format!("[{}]", items.join(", "))
    };
    let vary_s = if ca.vary.is_empty() {
        "null".to_string()
    } else {
        let items: Vec<String> = ca.vary.iter().map(|v| format!("{v:?}")).collect();
        format!("[{}]", items.join(", "))
    };
    let codes_s = if ca.cacheable_status_codes == [200] {
        "null".to_string()
    } else {
        let items: Vec<String> = ca
            .cacheable_status_codes
            .iter()
            .map(|c| c.to_string())
            .collect();
        format!("[{}]", items.join(", "))
    };
    (fn_name, format!("{name_s}, {wait_s}, {cc_s}, {vary_s}, {codes_s}"))
}

fn append_vary_header(headers: &mut BTreeMap<String, String>, token: &str) {
    match headers.get_mut("vary") {
        Some(existing) => {
            if !existing.split(',').any(|p| p.trim().eq_ignore_ascii_case(token)) {
                existing.push_str(", ");
                existing.push_str(token);
            }
        }
        None => {
            headers.insert("vary".to_string(), token.to_string());
        }
    }
}

fn emit_cors_preflight_return(
    cm: &CorsMw,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> String {
    emit_cors_preflight_return_ex(cm, outer_mws, header_pool, None, false)
}

fn emit_cors_preflight_return_ex(
    cm: &CorsMw,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
    async_catch: Option<&str>,
    precomputed_dyn_co: bool,
) -> String {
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
    if !matches!(cm.origin, CorsOrigin::Any) {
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
        append_vary_header(&mut base, "Access-Control-Request-Headers");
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
    let rid_set_js = outer_mws
        .iter()
        .flat_map(|o| &o.request_ids)
        .filter_map(|r| r.header_name.as_ref().map(|h| h.to_ascii_lowercase()))
        .next_back()
        .map(|rk| format!("__r.headers.set({rk:?}, __pyris_req_id); "))
        .unwrap_or_default();

    if let CorsOrigin::Dynamic {
        expr_js, is_async, ..
    } = &cm.origin
    {
        let hdr_no = header_pool.intern(204, base.clone());
        let (co_setup, ao_var) = if precomputed_dyn_co {
            (String::new(), "__pyris_co")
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
                "{co_setup}const __r = new Response(null, {hdr_no}); {rid_set_js}if ({ao_var}) __r.headers.set(\"access-control-allow-origin\", {ao_var}); return __r;"
            )
        } else {
            let mut with_rh = base;
            append_vary_header(&mut with_rh, "Access-Control-Request-Headers");
            let hdr_rh = header_pool.intern(204, with_rh);
            let rh_val_expr = "__rh.split(\",\").map((h) => h.trim()).join(\",\")";
            format!(
                "{co_setup}const __rh = request.headers.get(\"access-control-request-headers\"); if (!__rh) {{ const __r = new Response(null, {hdr_no}); {rid_set_js}if ({ao_var}) __r.headers.set(\"access-control-allow-origin\", {ao_var}); return __r; }} const __r = new Response(null, {hdr_rh}); {rid_set_js}if ({ao_var}) __r.headers.set(\"access-control-allow-origin\", {ao_var}); __r.headers.set(\"access-control-allow-headers\", {rh_val_expr}); return __r;"
            )
        };
        if *is_async && !precomputed_dyn_co {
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

fn emit_cors_preflight_guard(
    cm: &CorsMw,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> String {
    let ret = emit_cors_preflight_return(cm, outer_mws, header_pool);
    format!("if (method === \"OPTIONS\") {ret}")
}

pub(super) fn is_simple_static_mw_path(p: &str) -> bool {
    if p == "*" || p == "/*" {
        return true;
    }
    let check = p.strip_suffix("/*").unwrap_or(p);
    !check.contains('*') && !check.contains(':') && !check.contains('?')
}

fn parsed_path_to_js_regex_with_params(
    path: &crate::path::ParsedPath,
) -> Option<(String, Vec<String>)> {
    use crate::path::PathSegment;
    if path.segments.is_empty() {
        return Some(("^\\/$".to_string(), Vec::new()));
    }
    let mut re = String::from("^");
    let mut params = Vec::new();
    let total = path.segments.len();
    for (idx, seg) in path.segments.iter().enumerate() {
        match seg {
            PathSegment::Static(s) => {
                re.push_str("\\/");
                for ch in s.chars() {
                    if matches!(
                        ch,
                        '\\' | '^' | '$' | '.' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '/'
                    ) {
                        re.push('\\');
                    }
                    re.push(ch);
                }
            }
            PathSegment::Param {
                name,
                regex: Some(custom_re),
                optional,
            } => {
                if custom_re.contains('/') || custom_re.contains('\n') || custom_re.contains('\r') {
                    return None;
                }
                params.push(name.clone());
                if *optional {
                    re.push_str("(?:\\/(");
                    re.push_str(custom_re);
                    re.push_str("))?");
                } else {
                    re.push_str("\\/(");
                    re.push_str(custom_re);
                    re.push(')');
                }
            }
            PathSegment::Param {
                name,
                regex: None,
                optional,
            } => {
                params.push(name.clone());
                if *optional {
                    re.push_str("(?:\\/([^\\/]+))?");
                } else {
                    re.push_str("\\/([^\\/]+)");
                }
            }
            PathSegment::Wildcard if idx + 1 == total => {
                re.push_str("(?:\\/.*)?");
            }
            PathSegment::Wildcard => {
                re.push_str("\\/[^\\/]*");
            }
            PathSegment::Compound { .. } => return None,
        }
    }
    if path.has_trailing_slash {
        re.push_str("\\/");
    }
    re.push('$');
    Some((re, params))
}

fn emit_mw_path_test_expr(path: &crate::path::ParsedPath) -> String {
    let raw = path.raw.as_str();
    if raw == "*" || raw == "/*" {
        return "true".to_string();
    }
    if is_simple_static_mw_path(raw) {
        if let Some(prefix) = raw.strip_suffix("/*") {
            let prefix_slash = format!("{prefix}/");
            return format!("(pathname === {prefix:?} || pathname.startsWith({prefix_slash:?}))");
        }
        return format!("pathname === {raw:?}");
    }
    if let Some((re, _)) = parsed_path_to_js_regex_with_params(path) {
        return format!("/{re}/.test(pathname)");
    }
    format!("pathname === {raw:?}")
}

fn parsed_path_to_js_regex(path: &crate::path::ParsedPath) -> Option<String> {
    use crate::path::PathSegment;
    if path.segments.is_empty() {
        return Some("^\\/$".to_string());
    }
    let mut re = String::from("^");
    let total = path.segments.len();
    for (idx, seg) in path.segments.iter().enumerate() {
        match seg {
            PathSegment::Static(s) => {
                re.push_str("\\/");
                for ch in s.chars() {
                    if matches!(
                        ch,
                        '\\' | '^' | '$' | '.' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '/'
                    ) {
                        re.push('\\');
                    }
                    re.push(ch);
                }
            }
            PathSegment::Param {
                regex: Some(custom_re),
                optional: false,
                ..
            } => {
                if custom_re.contains('/') || custom_re.contains('\n') || custom_re.contains('\r') {
                    return None;
                }
                re.push_str("\\/(?:");
                re.push_str(custom_re);
                re.push(')');
            }
            PathSegment::Param {
                regex: None,
                optional: false,
                ..
            } => {
                re.push_str("\\/[^\\/]+");
            }
            PathSegment::Wildcard if idx + 1 == total => {
                re.push_str("(?:\\/.*)?");
            }
            _ => return None,
        }
    }
    if path.has_trailing_slash {
        re.push_str("\\/");
    }
    re.push('$');
    Some(re)
}

pub(super) fn can_aot_method_not_allowed(app: &AppIR) -> bool {
    if !app.dynamic_stmts.is_empty()
        || app.not_found.is_some()
        || app.on_error.is_some()
        || !app.pending_route_imports.is_empty()
    {
        return false;
    }
    app.routes.iter().all(|r| {
        matches!(r.method, HttpMethod::All | HttpMethod::Head)
            || r.path.is_static()
            || parsed_path_to_js_regex(&r.path).is_some()
    })
}

fn mw_path_covers(outer: &str, inner: &str) -> bool {
    if outer == "*" || outer == "/*" || outer == inner {
        return true;
    }
    if !is_simple_static_mw_path(outer) || !is_simple_static_mw_path(inner) {
        return false;
    }
    if let Some(op) = outer.strip_suffix("/*") {
        let target = inner.strip_suffix("/*").unwrap_or(inner);
        target == op || target.starts_with(&format!("{op}/"))
    } else {
        false
    }
}

pub(super) fn mw_paths_can_overlap(a: &str, b: &str) -> bool {
    if a == "*" || a == "/*" || b == "*" || b == "/*" {
        return true;
    }
    if !is_simple_static_mw_path(a) || !is_simple_static_mw_path(b) {
        return true;
    }
    mw_path_covers(a, b) || mw_path_covers(b, a)
}

fn is_pure_static_header_mw(m: &StaticHeaderMw) -> bool {
    m.cors.is_none()
        && m.bearer_tokens.is_empty()
        && m.basic_auths.is_empty()
        && m.z_validators.is_empty()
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
}

fn is_options_noop_mw(m: &StaticHeaderMw) -> bool {
    m.pre.is_empty()
        && m.post.is_empty()
        && m.post_delete.is_empty()
        && m.cors.is_none()
        && m.bearer_tokens.is_empty()
        && m.basic_auths.is_empty()
        && m.z_validators.is_empty()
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

fn emit_options_preflight_fast_path(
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
        && m.hono_validators.is_empty()
                        && m.csrf_guards.is_empty()
                        && m.request_ids.is_empty()
                        && m.custom_steps.is_empty()
                        && m.custom_post_steps.is_empty()
                        && !cm.origin.expr_uses_placeholders()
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

fn emit_request_id_stmt(rid: &RequestIdMw) -> String {
    if let Some(hname) = &rid.header_name {
        let hname_lower = hname.to_ascii_lowercase();
        let limit = rid.limit_length;
        format!(
            "let __pyris_req_id = request.headers.get({hname_lower:?}); if (!__pyris_req_id || __pyris_req_id.length > {limit} || __REQ_ID_RE.test(__pyris_req_id)) __pyris_req_id = crypto.randomUUID();"
        )
    } else {
        "const __pyris_req_id = crypto.randomUUID();".to_string()
    }
}

fn emit_trailing_slash_guard_js(
    ts: &TrailingSlashMw,
    outer_mws: &[&StaticHeaderMw],
    skip_method_check: bool,
) -> String {
    let method_cond = if skip_method_check {
        String::new()
    } else {
        "(method === \"GET\" || method === \"HEAD\") && ".to_string()
    };
    let (path_cond, loc_expr) = match ts.kind {
        TrailingSlashKind::Trim => (
            "pathname.length > 1 && pathname.charCodeAt(pathname.length - 1) === 47",
            "(__queryStart === -1 ? __url.slice(0, -1) : __url.slice(0, __queryStart - 1) + __url.slice(__queryStart))",
        ),
        TrailingSlashKind::Append => (
            "pathname.charCodeAt(pathname.length - 1) !== 47",
            "(__queryStart === -1 ? __url + \"/\" : __url.slice(0, __queryStart) + \"/\" + __url.slice(__queryStart))",
        ),
    };
    let mut h = BTreeMap::new();
    for outer in outer_mws {
        for (k, v) in &outer.pre {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    for outer in outer_mws.iter().rev() {
        for (k, v) in &outer.post {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &outer.post_delete {
            h.remove(&k.to_ascii_lowercase());
        }
    }
    h.remove("location");
    if h.is_empty() {
        format!(
            "if ({method_cond}{path_cond}) return new Response(null, {{ status: 301, headers: {{ location: {loc_expr} }} }});"
        )
    } else {
        let mut pairs = Vec::with_capacity(h.len() + 1);
        for (k, v) in &h {
            pairs.push(format!("{k:?}: {v:?}"));
        }
        pairs.push(format!("location: {loc_expr}"));
        format!(
            "if ({method_cond}{path_cond}) return new Response(null, {{ status: 301, headers: {{ {} }} }});",
            pairs.join(", ")
        )
    }
}

fn emit_body_limit_413_hdr(
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> String {
    let mut h = BTreeMap::new();
    for outer in outer_mws {
        for (k, v) in &outer.pre {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    h.entry("content-type".to_string())
        .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
    for outer in outer_mws.iter().rev() {
        for (k, v) in &outer.post {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &outer.post_delete {
            h.remove(&k.to_ascii_lowercase());
        }
    }
    header_pool.intern(413, h)
}

/// Returns `(sync_extract_and_401_js, async_verify_and_401_js)` for a `JwtAuthGuard`.
fn emit_jwt_guard_parts(
    jg: &JwtAuthGuard,
    suffix: &str,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> (String, String) {
    let mut h = BTreeMap::new();
    for outer in outer_mws {
        for (k, v) in &outer.pre {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    for outer in outer_mws.iter().rev() {
        for (k, v) in &outer.post {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &outer.post_delete {
            h.remove(&k.to_ascii_lowercase());
        }
    }
    let base_hdr = if h.is_empty() {
        "null".to_string()
    } else {
        header_pool.intern(401, h)
    };
    let realm_expr = match &jg.realm {
        Some(r) => format!("{r:?}"),
        None => "null".to_string(),
    };
    let mut opt_fields: Vec<String> = Vec::new();
    if !jg.nbf {
        opt_fields.push("nbf: false".to_string());
    }
    if !jg.exp {
        opt_fields.push("exp: false".to_string());
    }
    if !jg.iat {
        opt_fields.push("iat: false".to_string());
    }
    if let Some(iss) = &jg.iss {
        opt_fields.push(format!("iss: {iss:?}"));
    }
    if let Some(aud) = &jg.aud {
        if aud.len() == 1 {
            opt_fields.push(format!("aud: {:?}", aud[0]));
        } else {
            let items: Vec<String> = aud.iter().map(|a| format!("{a:?}")).collect();
            opt_fields.push(format!("aud: [{}]", items.join(", ")));
        }
    }
    if let Some(typ) = &jg.typ {
        opt_fields.push(format!("typ: {typ:?}"));
    }
    let opts_expr = if opt_fields.is_empty() {
        "null".to_string()
    } else {
        format!("{{ {} }}", opt_fields.join(", "))
    };
    let hdr_name = &jg.header_name;
    let cookie_else = match &jg.cookie {
        Some(ck) => format!(" else {{ __jt{suffix} = __pyris_get_cookie(request, {ck:?}); }}"),
        None => String::new(),
    };
    let allow_anon = matches!(jg.kind, JwtAuthKind::Jwk { allow_anon: true, .. });
    let missing_guard = if allow_anon {
        String::new()
    } else {
        format!(
            " if (!__jt{suffix}) return __pyris_jwt_401(request, {realm_expr}, \"invalid_request\", \"no authorization included in request\", {base_hdr});"
        )
    };
    let sync_js = format!(
        "const __jc{suffix} = request.headers.get({hdr_name:?}); let __jt{suffix}; if (__jc{suffix}) {{ const __jp{suffix} = __jc{suffix}.split(/\\s+/); if (__jp{suffix}.length !== 2 || __jp{suffix}[0].toLowerCase() !== \"bearer\") return __pyris_jwt_401(request, {realm_expr}, \"invalid_request\", \"invalid credentials structure\", {base_hdr}); __jt{suffix} = __jp{suffix}[1]; }}{cookie_else}{missing_guard}"
    );
    let async_js = match &jg.kind {
        JwtAuthKind::Hmac { secret, alg } => format!(
            "const __pyris_jwt_{suffix} = await __pyris_jwt_verify(__jt{suffix}, {secret:?}, {alg:?}, {opts_expr}); if (!__pyris_jwt_{suffix}) return __pyris_jwt_401(request, {realm_expr}, \"invalid_token\", \"token verification failure\", {base_hdr});"
        ),
        JwtAuthKind::Jwk {
            keys_expr,
            jwks_uri,
            algs,
            allow_anon,
        } => {
            let keys_s = keys_expr.as_deref().unwrap_or("null");
            let uri_s = match jwks_uri {
                Some(u) => format!("{u:?}"),
                None => "null".to_string(),
            };
            let algs_s = format!(
                "[{}]",
                algs.iter()
                    .map(|a| format!("{a:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if *allow_anon {
                format!(
                    "let __pyris_jwt_{suffix}; if (__jt{suffix}) {{ __pyris_jwt_{suffix} = await __pyris_jwk_verify(__jt{suffix}, {keys_s}, {uri_s}, {algs_s}, {opts_expr}); if (!__pyris_jwt_{suffix}) return __pyris_jwt_401(request, {realm_expr}, \"invalid_token\", \"token verification failure\", {base_hdr}); }}"
                )
            } else {
                format!(
                    "const __pyris_jwt_{suffix} = await __pyris_jwk_verify(__jt{suffix}, {keys_s}, {uri_s}, {algs_s}, {opts_expr}); if (!__pyris_jwt_{suffix}) return __pyris_jwt_401(request, {realm_expr}, \"invalid_token\", \"token verification failure\", {base_hdr});"
                )
            }
        }
    };
    (sync_js, async_js)
}

fn mount_strip_len(mw_path: &str) -> usize {
    if mw_path == "*" || mw_path == "/*" {
        0
    } else {
        mw_path.trim_end_matches('*').trim_end_matches('/').len()
    }
}

fn emit_mount_guard_js(mt: &MountMw, strip_len: usize, uid: &str) -> String {
    let h = &mt.handler_expr;
    if mt.replace_request {
        format!(
            "const __mreq_{uid} = __pyris_mount_req(request, __url, __pathStart, __queryStart, pathname, {strip_len}); if (__mreq_{uid} instanceof Response) return __mreq_{uid}; const __mr_{uid} = await ({h})(__mreq_{uid}, env, executionCtx); if (__mr_{uid}) return __mr_{uid};"
        )
    } else {
        format!(
            "const __mr_{uid} = await ({h})(request, env, executionCtx); if (__mr_{uid}) return __mr_{uid};"
        )
    }
}

fn format_ip4_rule_list(rules: &[Ip4Rule], ip4_var: &str) -> String {
    rules
        .iter()
        .map(|r| match r {
            Ip4Rule::Wildcard => "true".to_string(),
            Ip4Rule::Static(v) => format!("{ip4_var} === {v}"),
            Ip4Rule::Cidr { net, mask } => format!("(({ip4_var} & {mask}) >>> 0) === {net}"),
        })
        .collect::<Vec<_>>()
        .join(" || ")
}

fn emit_ip_restriction_guard_js(
    ir: &IpRestrictionGuard,
    hdr: &str,
    uid: usize,
) -> String {
    let raw_var = format!("__pyris_ipr_{uid}");
    let ip4_var = format!("__pyris_ip4_{uid}");
    let mut parts = vec![
        format!("const {raw_var} = {};", ir.get_ip_expr),
        format!(
            "const {ip4_var} = __pyris_ip4(typeof {raw_var} === \"string\" ? {raw_var} : {raw_var}?.remote?.address);"
        ),
        format!("if ({ip4_var} === -1) return new Response(\"Forbidden\", {hdr});"),
    ];
    if !ir.deny_rules.is_empty() {
        if ir.deny_rules.iter().any(|r| matches!(r, Ip4Rule::Wildcard)) {
            parts.push(format!("return new Response(\"Forbidden\", {hdr});"));
            return parts.join(" ");
        }
        let cond = format_ip4_rule_list(&ir.deny_rules, &ip4_var);
        parts.push(format!(
            "if ({ip4_var} >= 0 && ({cond})) return new Response(\"Forbidden\", {hdr});"
        ));
    }
    if ir.has_allow_list && !ir.allow_rules.iter().any(|r| matches!(r, Ip4Rule::Wildcard)) {
        let cond = format_ip4_rule_list(&ir.allow_rules, &ip4_var);
        parts.push(format!(
            "if ({ip4_var} < 0 || !({cond})) return new Response(\"Forbidden\", {hdr});"
        ));
    }
    parts.join(" ")
}

fn emit_some_guard_js(
    branches: &[SomeBranch],
    outer_refs: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
    uid: usize,
) -> String {
    let apply_outer_headers = |h: &mut BTreeMap<String, String>| {
        for outer in outer_refs {
            for (k, v) in &outer.pre {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
        for outer in outer_refs.iter().rev() {
            for (k, v) in &outer.post {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
            for k in &outer.post_delete {
                h.remove(&k.to_ascii_lowercase());
            }
        }
    };

    let lbl = format!("__pyris_some_{uid}");
    let mut body = Vec::with_capacity(branches.len());
    for (bi, b) in branches.iter().enumerate() {
        let is_last = bi + 1 == branches.len();
        match b {
            SomeBranch::Bearer(tok) => {
                let expected = format!("Bearer {tok}");
                if is_last {
                    let mut h = BTreeMap::new();
                    h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
                    h.insert("www-authenticate".to_string(), "Bearer realm=\"\"".to_string());
                    apply_outer_headers(&mut h);
                    let hdr = header_pool.intern(401, h);
                    body.push(format!(
                        "if (request.headers.get(\"authorization\") !== {expected:?}) return new Response(\"Unauthorized\", {hdr});"
                    ));
                } else {
                    body.push(format!(
                        "if (request.headers.get(\"authorization\") === {expected:?}) break {lbl};"
                    ));
                }
            }
            SomeBranch::Basic(ba) => {
                let bvar = format!("__pyris_sba_{uid}_{bi}");
                let expected_full = format!("Basic {}", ba.expected_b64);
                let expected_b64 = &ba.expected_b64;
                let fail_cond = format!(
                    "{bvar} !== {expected_full:?} && (!{bvar} || !__BASIC_AUTH_RE.test({bvar}) || {bvar}.trim().slice(5).trim() !== {expected_b64:?})"
                );
                if is_last {
                    let mut h = BTreeMap::new();
                    h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
                    let escaped_realm = ba.realm.replace('\\', "\\\\").replace('"', "\\\"");
                    h.insert(
                        "www-authenticate".to_string(),
                        format!("Basic realm=\"{escaped_realm}\""),
                    );
                    apply_outer_headers(&mut h);
                    let hdr = header_pool.intern(401, h);
                    let msg = &ba.invalid_message;
                    body.push(format!(
                        "const {bvar} = request.headers.get(\"authorization\"); if ({fail_cond}) return new Response({msg:?}, {hdr});"
                    ));
                } else {
                    body.push(format!(
                        "const {bvar} = request.headers.get(\"authorization\"); if (!({fail_cond})) break {lbl};"
                    ));
                }
            }
            SomeBranch::Ip(ir) => {
                let raw_var = format!("__pyris_sipr_{uid}_{bi}");
                let ip4_var = format!("__pyris_sip4_{uid}_{bi}");
                let mut fail_parts = vec![format!("{ip4_var} === -1")];
                let mut always_fail = false;
                if !ir.deny_rules.is_empty() {
                    if ir.deny_rules.iter().any(|r| matches!(r, Ip4Rule::Wildcard)) {
                        always_fail = true;
                    } else {
                        let cond = format_ip4_rule_list(&ir.deny_rules, &ip4_var);
                        fail_parts.push(format!("({ip4_var} >= 0 && ({cond}))"));
                    }
                }
                if !always_fail
                    && ir.has_allow_list
                    && !ir.allow_rules.iter().any(|r| matches!(r, Ip4Rule::Wildcard))
                {
                    let cond = format_ip4_rule_list(&ir.allow_rules, &ip4_var);
                    fail_parts.push(format!("({ip4_var} < 0 || !({cond}))"));
                }
                let setup = format!(
                    "const {raw_var} = {}; const {ip4_var} = __pyris_ip4(typeof {raw_var} === \"string\" ? {raw_var} : {raw_var}?.remote?.address);",
                    ir.get_ip_expr
                );
                if is_last {
                    let mut h = BTreeMap::new();
                    apply_outer_headers(&mut h);
                    h.entry("content-type".to_string())
                        .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
                    let hdr = header_pool.intern(403, h);
                    if always_fail {
                        body.push(format!(
                            "{setup} return new Response(\"Forbidden\", {hdr});"
                        ));
                    } else {
                        let fail_cond = fail_parts.join(" || ");
                        body.push(format!(
                            "{setup} if ({fail_cond}) return new Response(\"Forbidden\", {hdr});"
                        ));
                    }
                } else if !always_fail {
                    let fail_cond = fail_parts.join(" || ");
                    body.push(format!("{setup} if (!({fail_cond})) break {lbl};"));
                }
            }
            SomeBranch::Csrf(cg) => {
                let fail_cond = csrf_fail_cond(cg, false);
                if is_last {
                    let mut h = BTreeMap::new();
                    apply_outer_headers(&mut h);
                    let hdr = header_pool.intern(403, h);
                    body.push(format!(
                        "if ({fail_cond}) return new Response(\"Forbidden\", {hdr});"
                    ));
                } else {
                    body.push(format!("if (!({fail_cond})) break {lbl};"));
                }
            }
            SomeBranch::Pred(expr_js) => {
                if is_last {
                    body.push(format!(
                        "if (({expr_js}) !== true) throw new Error(\"No successful middleware found\");"
                    ));
                } else {
                    body.push(format!("if (({expr_js}) === true) break {lbl};"));
                }
            }
        }
    }
    if branches.len() <= 1 {
        body.join(" ")
    } else {
        format!("{lbl}: {{ {} }}", body.join(" "))
    }
}

fn emit_method_override_guard_parts(
    mo: &MethodOverrideMode,
    uid: usize,
    skip_get_check: bool,
) -> (Option<String>, Option<String>) {
    let not_get_prefix = if skip_get_check {
        ""
    } else {
        "if (method !== \"GET\") { "
    };
    let not_get_suffix = if skip_get_check { "" } else { " }" };
    match mo {
        MethodOverrideMode::Header { header_name } => {
            let v = format!("__pyris_mo_{uid}");
            let h = format!("__pyris_mh_{uid}");
            let js = format!(
                "{not_get_prefix}const {v} = request.headers.get({header_name:?}); if ({v}) {{ const {h} = new Headers(request.headers); {h}.delete({header_name:?}); if (/^(?:GET|HEAD)$/i.test({v})) {{ {h}.delete(\"content-type\"); {h}.delete(\"content-length\"); return __pyris_fetch(new Request(__url, {{ headers: {h}, method: {v} }}), env, executionCtx); }} return __pyris_fetch(new Request(__url, {{ body: request.body, headers: {h}, method: {v}, duplex: request.body ? \"half\" : undefined }}), env, executionCtx); }}{not_get_suffix}"
            );
            (Some(js), None)
        }
        MethodOverrideMode::Query { query_name } => {
            let qs = format!("__pyris_mqs_{uid}");
            let v = format!("__pyris_mo_{uid}");
            let u = format!("__pyris_mu_{uid}");
            let h = format!("__pyris_mh_{uid}");
            let js = format!(
                "{not_get_prefix}const {qs} = __url.indexOf(\"?\", 8); const {v} = __pyris_query(__url, {qs}, {query_name:?}); if ({v}) {{ const {u} = new URL(__url); {u}.searchParams.delete({query_name:?}); if (/^(?:GET|HEAD)$/i.test({v})) {{ const {h} = new Headers(request.headers); {h}.delete(\"content-type\"); {h}.delete(\"content-length\"); return __pyris_fetch(new Request({u}.toString(), {{ headers: {h}, method: {v} }}), env, executionCtx); }} return __pyris_fetch(new Request({u}.toString(), {{ body: request.body, headers: request.headers, method: {v}, duplex: request.body ? \"half\" : undefined }}), env, executionCtx); }}{not_get_suffix}"
            );
            (Some(js), None)
        }
        MethodOverrideMode::Form { field_name } => {
            let ct = format!("__pyris_mct_{uid}");
            let cr = format!("__pyris_mcr_{uid}");
            let fd = format!("__pyris_mfd_{uid}");
            let usp = format!("__pyris_musp_{uid}");
            let v = format!("__pyris_mo_{uid}");
            let h = format!("__pyris_mh_{uid}");
            let js = format!(
                "{not_get_prefix}const {ct} = request.headers.get(\"content-type\"); if ({ct} && {ct}.startsWith(\"multipart/form-data\")) {{ const {cr} = request.clone(); const {fd} = await {cr}.formData(); const {v} = {fd}.get({field_name:?}); if ({v}) {{ const {h} = new Headers(request.headers); {h}.delete(\"content-type\"); {h}.delete(\"content-length\"); if (/^(?:GET|HEAD)$/i.test({v})) return __pyris_fetch(new Request(__url, {{ headers: {h}, method: {v} }}), env, executionCtx); {fd}.delete({field_name:?}); return __pyris_fetch(new Request(__url, {{ body: {fd}, headers: {h}, method: {v} }}), env, executionCtx); }} }} else if ({ct} && {ct}.startsWith(\"application/x-www-form-urlencoded\")) {{ const {cr} = request.clone(); const {usp} = new URLSearchParams(await {cr}.text()); const {v} = {usp}.get({field_name:?}); if ({v}) {{ {usp}.delete({field_name:?}); const {h} = new Headers(request.headers); {h}.delete(\"content-length\"); if (/^(?:GET|HEAD)$/i.test({v})) {{ {h}.delete(\"content-type\"); return __pyris_fetch(new Request(__url, {{ headers: {h}, method: {v} }}), env, executionCtx); }} return __pyris_fetch(new Request(__url, {{ body: {usp}, headers: {h}, method: {v} }}), env, executionCtx); }} }}{not_get_suffix}"
            );
            (None, Some(js))
        }
    }
}

fn csrf_fail_cond(cg: &CsrfGuard, skip_method_check: bool) -> String {
    let method_cond = if skip_method_check {
        String::new()
    } else {
        "method !== \"GET\" && method !== \"HEAD\" && method !== \"OPTIONS\" && ".to_string()
    };
    let sfs_not_allowed = match cg.sec_fetch_sites.as_slice() {
        [] => "true".to_string(),
        [single] => format!("request.headers.get(\"sec-fetch-site\") !== {single:?}"),
        many => {
            let conds: Vec<String> = many.iter().map(|s| format!("__sfs !== {s:?}")).collect();
            format!(
                "((__sfs) => {})(request.headers.get(\"sec-fetch-site\"))",
                conds.join(" && ")
            )
        }
    };
    let origin_not_allowed = match &cg.origins {
        None => "request.headers.get(\"origin\") !== new URL(__url).origin".to_string(),
        Some(list) => match list.as_slice() {
            [] => "true".to_string(),
            [single] => format!("request.headers.get(\"origin\") !== {single:?}"),
            many => {
                let conds: Vec<String> = many.iter().map(|s| format!("__co !== {s:?}")).collect();
                format!(
                    "((__co) => {})(request.headers.get(\"origin\"))",
                    conds.join(" && ")
                )
            }
        },
    };
    format!(
        "{method_cond}{sfs_not_allowed} && {origin_not_allowed} && __CSRF_CT_RE.test(request.headers.get(\"content-type\") || \"text/plain\")"
    )
}

fn emit_csrf_guard_js_with_ret(
    cg: &CsrfGuard,
    ret_403_stmt: &str,
    skip_method_check: bool,
    uid: usize,
) -> String {
    if !cg.has_callback() {
        let cond = csrf_fail_cond(cg, skip_method_check);
        return format!("if ({cond}) {ret_403_stmt}");
    }
    let method_cond = if skip_method_check {
        String::new()
    } else {
        "method !== \"GET\" && method !== \"HEAD\" && method !== \"OPTIONS\" && ".to_string()
    };
    let sfs_var = format!("__sfs_{uid}");
    let sfs_ok_var = format!("__sfs_ok_{uid}");
    let ori_var = format!("__ori_{uid}");
    let ori_ok_var = format!("__ori_ok_{uid}");
    let sfs_allowed_expr = if let Some(cb) = &cg.sec_fetch_site_cb {
        let body = cb.expr_js.replace("__PYRIS_CSRF_SFS__", &sfs_var);
        format!(
            "({sfs_var} !== null && ({sfs_var} === \"same-origin\" || {sfs_var} === \"same-site\" || {sfs_var} === \"none\" || {sfs_var} === \"cross-site\") ? {body} : false)"
        )
    } else {
        match cg.sec_fetch_sites.as_slice() {
            [] => "false".to_string(),
            [single] => format!("{sfs_var} === {single:?}"),
            many => many
                .iter()
                .map(|s| format!("{sfs_var} === {s:?}"))
                .collect::<Vec<_>>()
                .join(" || "),
        }
    };
    let ori_allowed_expr = if let Some(cb) = &cg.origin_cb {
        let body = cb.expr_js.replace("__PYRIS_CSRF_ORIGIN__", &ori_var);
        format!("({ori_var} !== null ? {body} : false)")
    } else {
        match &cg.origins {
            None => format!("{ori_var} === new URL(__url).origin"),
            Some(list) => match list.as_slice() {
                [] => "false".to_string(),
                [single] => format!("{ori_var} === {single:?}"),
                many => many
                    .iter()
                    .map(|s| format!("{ori_var} === {s:?}"))
                    .collect::<Vec<_>>()
                    .join(" || "),
            },
        }
    };
    format!(
        "if ({method_cond}__CSRF_CT_RE.test(request.headers.get(\"content-type\") || \"text/plain\")) {{ const {sfs_var} = request.headers.get(\"sec-fetch-site\"); const {sfs_ok_var} = {sfs_allowed_expr}; if (!{sfs_ok_var}) {{ const {ori_var} = request.headers.get(\"origin\"); const {ori_ok_var} = {ori_allowed_expr}; if (!{ori_ok_var}) {ret_403_stmt} }} }}"
    )
}

fn emit_csrf_guard_js(cg: &CsrfGuard, hdr: &str, skip_method_check: bool) -> String {
    let ret = format!("return new Response(\"Forbidden\", {hdr});");
    emit_csrf_guard_js_with_ret(cg, &ret, skip_method_check, 0)
}

fn build_ctx_ctor(
    req_route_meta: bool,
    req_param: bool,
    route_path: Option<&str>,
    params: &[TrieParam],
) -> String {
    let has_params = req_param && !params.is_empty();
    let rp_opt = if req_route_meta { route_path } else { None };
    let mut s = String::from("new __PyrisContext(request, pathname, env, executionCtx");
    if req_route_meta {
        if has_params {
            let rp = rp_opt.unwrap_or("");
            let fields: Vec<String> = params
                .iter()
                .map(|p| format!("{:?}: {}", p.name, p.expr))
                .collect();
            s.push_str(&format!(", {rp:?}, {{ {} }}", fields.join(", ")));
        } else if let Some(rp) = rp_opt {
            s.push_str(&format!(", {rp:?}"));
        }
    } else if has_params {
        let fields: Vec<String> = params
            .iter()
            .map(|p| format!("{:?}: {}", p.name, p.expr))
            .collect();
        s.push_str(&format!(", {{ {} }}", fields.join(", ")));
    }
    s.push(')');
    s
}

fn emit_chain_return(
    out: &mut String,
    indent: &str,
    chain: &[String],
    head_aware: bool,
    needs_head_helper: bool,
    route_path: Option<&str>,
    chain_pool: &mut ChainPool,
) {
    let head_arg = if head_aware { "__isHead" } else { "false" };
    let head_suffix = if needs_head_helper {
        format!(", {head_arg}")
    } else {
        String::new()
    };
    let ctx_ctor = build_ctx_ctor(route_path.is_some(), false, route_path, &[]);
    if chain.len() == 1 {
        let h = &chain[0];
        out.push_str(&format!(
            "{indent}return __pyris_single({h}, {ctx_ctor}{head_suffix});\n"
        ));
    } else if chain.len() == 2 {
        out.push_str(&format!(
            "{indent}return __pyris_compose2({}, {}, {ctx_ctor}{head_suffix});\n",
            chain[0], chain[1]
        ));
    } else {
        let idx = chain_pool.intern(chain);
        out.push_str(&format!(
            "{indent}return __pyris_compose_head(__CH_{idx}, {ctx_ctor}{head_suffix});\n"
        ));
    }
}

fn emit_language_detect_call(ld: &LanguageDetectorMw) -> String {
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
    format!(
        "__pyris_detect_lang(request, __url, __queryStart, pathname, {:?}, {sup_js}, {comp_js}, {}, {:?}, {:?}, {:?}, {})",
        ld.order,
        ld.ignore_case,
        ld.lookup_query,
        ld.lookup_cookie,
        ld.lookup_header,
        ld.lookup_path_index,
    )
}

fn emit_language_detect_stmt(ld: &LanguageDetectorMw) -> String {
    let call = emit_language_detect_call(ld);
    if ld.cache_cookie.is_some() {
        format!(
            "const __pyris_lang_d = {call}; const __pyris_lang = __pyris_lang_d || {:?};",
            ld.fallback
        )
    } else {
        format!("const __pyris_lang = {call} || {:?};", ld.fallback)
    }
}

fn format_lang_cookie_expr(prefix: &str, suffix: &str, needs_encode: bool, var: &str) -> String {
    if needs_encode {
        format!("{prefix:?} + encodeURIComponent({var}) + {suffix:?}")
    } else {
        format!("{prefix:?} + {var} + {suffix:?}")
    }
}

fn wrap_return_with_lang_cookie(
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

fn wrap_return_with_dyn_headers(
    stmt: String,
    dyn_headers: &[(String, String, bool)],
) -> String {
    if dyn_headers.is_empty() {
        return stmt;
    }
    let mut ops = String::new();
    for (idx, (k, v_expr, append)) in dyn_headers.iter().enumerate() {
        let trimmed = v_expr.trim();
        let dyn_key = k.strip_prefix('\0');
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

fn build_inlined_return_stmt(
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
    let stmt = wrap_return_with_dyn_headers(stmt, &res.dyn_headers);
    let dyn_lang_cookie = mws.iter().rev().find_map(|m| {
        m.language_detectors
            .iter()
            .rev()
            .find_map(|ld| ld.cache_cookie.as_ref())
    });
    Some(wrap_return_with_lang_cookie(stmt, dyn_lang_cookie))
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
            let oe_ret = build_inlined_return_stmt(oe, mws, head_aware, header_pool, None)?;
            return Some(format!("{{ const err = {}; {oe_ret} }}", res.body_expr));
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

    if matches!(res.kind, InlineKind::RedirectDynamic | InlineKind::RawResponse) {
        return None;
    }
    let mut headers = BTreeMap::new();
    let mut dyn_req_id_hdr: Option<String> = None;
    let mut dyn_cors_origin: Option<&CorsOrigin> = None;
    for mw in mws {
        for (k, v) in &mw.pre {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        if let Some(cm) = &mw.cors {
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
        for rid in &mw.request_ids {
            if let Some(hname) = &rid.header_name {
                let low = hname.to_ascii_lowercase();
                headers.remove(&low);
                dyn_req_id_hdr = Some(low);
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
        if dyn_cors_origin.is_some() || dyn_req_id_hdr.is_some() || res.status_expr.is_some() {
            return None;
        }
        let mut post_overwritten = HashSet::new();
        for mw in mws.iter().rev() {
            if let Some(cm) = &mw.cors {
                if !matches!(cm.origin, CorsOrigin::Any) {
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
        if dyn_req_id_hdr.as_deref() == Some(low.as_str()) {
            dyn_req_id_hdr = None;
        }
        headers.insert(low, v.clone());
    }
    for mw in mws.iter().rev() {
        if let Some(cm) = &mw.cors {
            if !matches!(cm.origin, CorsOrigin::Any) {
                append_vary_header(&mut headers, "Origin");
            }
        }
        for (k, v) in &mw.post {
            let low = k.to_ascii_lowercase();
            if dyn_req_id_hdr.as_deref() == Some(low.as_str()) {
                dyn_req_id_hdr = None;
            }
            headers.insert(low, v.clone());
        }
        for k in &mw.post_delete {
            let low = k.to_ascii_lowercase();
            if dyn_req_id_hdr.as_deref() == Some(low.as_str()) {
                dyn_req_id_hdr = None;
            }
            headers.remove(&low);
        }
    }
    let is_null_body = matches!(res.kind, InlineKind::RedirectStatic(_)) || body_expr == "null";
    if let Some(st_expr) = &res.status_expr {
        if dyn_cors_origin.is_some() || dyn_req_id_hdr.is_some() {
            return None;
        }
        let init_js = if headers.is_empty() {
            format!("{{ status: {st_expr} }}")
        } else {
            let hdr_pairs: Vec<String> = headers
                .iter()
                .map(|(k, v)| format!("{k:?}: {v:?}"))
                .collect();
            format!("{{ status: {st_expr}, headers: {{ {} }} }}", hdr_pairs.join(", "))
        };
        return Some(if is_null_body {
            format!("return new Response(null, {init_js});")
        } else if head_aware {
            format!("return __isHead ? new Response(null, {init_js}) : new Response({body_expr}, {init_js});")
        } else {
            format!("return new Response({body_expr}, {init_js});")
        });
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
                if let Some(req_id_key) = req_id_opt {
                    return Some(format!(
                        "{{ {mk_res} __r.headers.set({req_id_key:?}, __pyris_req_id); if (__pyris_co) __r.headers.set(\"access-control-allow-origin\", __pyris_co); return __r; }}"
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
                if !headers.is_empty() {
                    let base_hdr = header_pool.intern(status, headers);
                    let mk_res = if head_aware && !is_null_body {
                        format!("const __r = __isHead ? new Response(null, {base_hdr}) : new Response({body_expr}, {base_hdr});")
                    } else {
                        format!("const __r = new Response({body_expr}, {base_hdr});")
                    };
                    if let Some(req_id_key) = req_id_opt {
                        return Some(format!(
                            "{{ const __co = request.headers.get(\"origin\"); {mk_res} __r.headers.set({req_id_key:?}, __pyris_req_id); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); return __r; }}"
                        ));
                    }
                    return Some(format!(
                        "{{ const __co = request.headers.get(\"origin\"); {mk_res} if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); return __r; }}"
                    ));
                }
                let mut base_entries: Vec<String> = Vec::new();
                if let Some(req_id_key) = req_id_opt {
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
    if let Some(req_id_key) = dyn_req_id_hdr {
        if !headers.is_empty() {
            let base_hdr = header_pool.intern(status, headers);
            return Some(if head_aware && !is_null_body {
                format!(
                    "{{ const __r = __isHead ? new Response(null, {base_hdr}) : new Response({body_expr}, {base_hdr}); __r.headers.set({req_id_key:?}, __pyris_req_id); return __r; }}"
                )
            } else {
                format!(
                    "{{ const __r = new Response({body_expr}, {base_hdr}); __r.headers.set({req_id_key:?}, __pyris_req_id); return __r; }}"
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

#[allow(clippy::too_many_arguments)]
pub(super) fn try_inline_chain(
    chain: &[String],
    params: &[TrieParam],
    allow_non_options_mw: bool,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
    route_path: Option<&str>,
    inlined_on_error: Option<&InlineResponse>,
    inlined_not_found: Option<&InlineResponse>,
) -> Option<(InlineResponse, Vec<StaticHeaderMw>)> {
    let last_code = chain.last().and_then(|id| handler_code_map.get(id))?;
    let mut static_mws = Vec::with_capacity(chain.len().saturating_sub(1));
    let mut active_renderer: Option<JsxRendererMw> = None;

    let mut cors_count = 0usize;
    for mw_id in &chain[..chain.len().saturating_sub(1)] {
        let mw_code = handler_code_map.get(mw_id)?;
        if let Some(mut parsed_mw) = extract_static_header_middleware(mw_code, official_mw) {
            if parsed_mw.cors.is_some() {
                let _ = allow_non_options_mw;
                cors_count += 1;
                if cors_count > 1 {
                    return None;
                }
            }
            if !parsed_mw.mounts.is_empty() {
                let p = official_mw
                    .handler_mw_paths
                    .get(mw_id)
                    .map(|s| s.as_str())
                    .or(route_path)?;
                for mt in &mut parsed_mw.mounts {
                    if mt.replace_request {
                        if !is_simple_static_mw_path(p) {
                            return None;
                        }
                        mt.strip_len = mount_strip_len(p);
                    }
                }
            }
            static_mws.push(parsed_mw);
        } else if let Some(r) = jsx_aot::extract_jsx_renderer_middleware(mw_code, jsx_ctx) {
            if active_renderer.is_some() {
                return None;
            }
            active_renderer = Some(r);
        } else {
            return None;
        }
    }

    let mut valid_targets: Vec<String> = Vec::new();
    let mut request_id_count = 0usize;
    let mut promoted_vars: Vec<(String, String)> = Vec::new();
    let mut known_string_vars: Vec<String> = Vec::new();
    let mut var_idx = 0usize;
    for (mw_idx, mw) in static_mws.iter_mut().enumerate() {
        for zv in &mw.z_validators {
            if valid_targets.iter().any(|t| t == &zv.target) {
                return None;
            }
            valid_targets.push(zv.target.clone());
        }
        for hv in &mw.hono_validators {
            if valid_targets.iter().any(|t| t == &hv.target) {
                return None;
            }
            valid_targets.push(hv.target.clone());
        }
        for _ in &mw.request_ids {
            request_id_count += 1;
            promoted_vars.push(("requestId".to_string(), "__pyris_req_id".to_string()));
        }
        for _ in &mw.language_detectors {
            promoted_vars.push(("language".to_string(), "__pyris_lang".to_string()));
            known_string_vars.push("__pyris_lang".to_string());
        }
        for (ji, _) in mw.jwt_auths.iter().enumerate() {
            let var_name = if mw.jwt_auths.len() == 1 {
                format!("__pyris_jwt_{mw_idx}")
            } else {
                format!("__pyris_jwt_{mw_idx}_{ji}")
            };
            promoted_vars.push(("jwtPayload".to_string(), var_name));
        }
        let mw_prefix = format!("__pyris_m{mw_idx}_");
        let mut mw_known_strings: HashSet<String> = HashSet::new();
        let mut mw_const_strings: HashMap<String, String> = HashMap::new();
        let mut mw_local_consts: HashSet<String> = HashSet::new();
        if let Some(CorsOrigin::Dynamic { expr_js, .. }) =
            mw.cors.as_mut().map(|c| &mut c.origin)
        {
            *expr_js = resolve_mw_var_placeholders(expr_js, &promoted_vars, params);
        }
        for cg in &mut mw.csrf_guards {
            if let Some(cb) = &mut cg.origin_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
            if let Some(cb) = &mut cg.sec_fetch_site_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
        }
        for (_, expr) in &mut mw.pre_dyn {
            *expr = resolve_mw_var_placeholders(expr, &promoted_vars, params)
                .replace("__PYRIS_MW_", &mw_prefix);
        }
        for step in &mut mw.custom_steps {
            match step {
                CustomMwStep::LocalConst { ident, expr } => {
                    *expr = resolve_mw_var_placeholders(expr, &promoted_vars, params);
                    mw_local_consts.insert(ident.clone());
                    if let Some(lit) = super::json_aot::extract_js_string_literal(expr) {
                        mw_const_strings.insert(ident.clone(), lit);
                        mw_known_strings.insert(ident.clone());
                    } else if super::json_aot::is_guaranteed_string_expr(expr, &mw_known_strings) {
                        mw_known_strings.insert(ident.clone());
                    }
                }
                CustomMwStep::Guard { cond, res, .. } => {
                    *cond = resolve_mw_var_placeholders(cond, &promoted_vars, params);
                    resolve_mw_var_placeholders_in_response(res, &promoted_vars, params);
                    if let Some((id, lit)) = super::json_aot::extract_guarded_string_eq(cond) {
                        mw_const_strings.insert(id.clone(), lit);
                        mw_known_strings.insert(id);
                    }
                }
                CustomMwStep::SetVar { key, expr } => {
                    *expr = resolve_mw_var_placeholders(expr, &promoted_vars, params);
                    let trimmed = expr.trim();
                    if let Some(lit) = mw_const_strings
                        .get(trimmed)
                        .cloned()
                        .or_else(|| super::json_aot::extract_js_string_literal(expr))
                    {
                        // Round 34: Guard-proven or literal string constant propagation into `c.get`/`c.var`
                        promoted_vars.push((key.clone(), format!("{lit:?}")));
                    } else if mw_local_consts.contains(trimmed) {
                        // Round 37: Reuse existing LocalConst identifier directly instead of copying to `__pyris_var_N`
                        let aliased = trimmed.replace("__PYRIS_MW_", &mw_prefix);
                        if super::json_aot::is_guaranteed_string_expr(expr, &mw_known_strings) {
                            known_string_vars.push(aliased.clone());
                        }
                        promoted_vars.push((key.clone(), aliased));
                    } else {
                        let var_name = format!("__pyris_var_{var_idx}");
                        if super::json_aot::is_guaranteed_string_expr(expr, &mw_known_strings) {
                            known_string_vars.push(var_name.clone());
                        }
                        promoted_vars.push((key.clone(), var_name));
                        var_idx += 1;
                    }
                }
                CustomMwStep::Stmt(s) => {
                    *s = resolve_mw_var_placeholders(s, &promoted_vars, params);
                }
            }
        }
        for cps in &mut mw.custom_post_steps {
            cps.resolve_placeholders(&promoted_vars, params);
        }
    }
    if request_id_count > 1 {
        return None;
    }
    let total_loggers: usize = static_mws.iter().map(|m| m.loggers.len()).sum();
    if total_loggers > 1 {
        return None;
    }
    let total_timings: usize = static_mws.iter().map(|m| m.timings.len()).sum();
    if total_timings > 1 {
        return None;
    }
    let total_etags: usize = static_mws.iter().map(|m| m.etags.len()).sum();
    if total_etags > 1 {
        return None;
    }
    let total_compresses: usize = static_mws.iter().map(|m| m.compresses.len()).sum();
    if total_compresses > 1 {
        return None;
    }
    let total_pretty_jsons: usize = static_mws.iter().map(|m| m.pretty_jsons.len()).sum();
    if total_pretty_jsons > 1 {
        return None;
    }
    let total_caches: usize = static_mws.iter().map(|m| m.caches.len()).sum();
    if total_caches > 1
        || (total_caches > 0
            && (total_loggers > 0
                || total_timings > 0
                || total_etags > 0
                || total_compresses > 0
                || total_pretty_jsons > 0
                || static_mws.iter().any(|m| !m.timeouts.is_empty())))
    {
        return None;
    }
    let total_language_detectors: usize =
        static_mws.iter().map(|m| m.language_detectors.len()).sum();
    if total_language_detectors > 1 {
        return None;
    }
    let total_method_not_alloweds = static_mws.iter().filter(|m| m.has_method_not_allowed).count();
    if total_method_not_alloweds > 1 {
        return None;
    }
    let mw_is_async = |m: &StaticHeaderMw| {
        !m.z_validators.is_empty()
            || m.custom_steps_is_async
            || m.cors.as_ref().is_some_and(|c| c.origin.is_async())
            || m.csrf_guards.iter().any(|cg| cg.is_async())
            || !m.body_limits.is_empty()
            || !m.jwt_auths.is_empty()
            || !m.mounts.is_empty()
            || m.hono_validators.iter().any(|hv| {
                hv.is_async || matches!(hv.target.as_str(), "json" | "form")
            })
    };
    let lg_pos = static_mws.iter().position(|m| !m.loggers.is_empty());
    let tm_pos = static_mws.iter().position(|m| !m.timings.is_empty());
    let et_pos = static_mws.iter().position(|m| !m.etags.is_empty());
    let cp_pos = static_mws.iter().position(|m| !m.compresses.is_empty());
    let pj_pos = static_mws.iter().position(|m| !m.pretty_jsons.is_empty());
    let ca_pos = static_mws.iter().position(|m| !m.caches.is_empty());
    if let Some(lg_idx) = lg_pos {
        if static_mws[..lg_idx].iter().any(mw_is_async) {
            return None;
        }
    }
    if let Some(tm_idx) = tm_pos {
        if static_mws[..tm_idx].iter().any(mw_is_async) {
            return None;
        }
    }
    if let Some(et_idx) = et_pos {
        if static_mws[..et_idx].iter().any(mw_is_async) {
            return None;
        }
    }
    if let Some(cp_idx) = cp_pos {
        if static_mws[..cp_idx].iter().any(mw_is_async) {
            return None;
        }
    }
    if let Some(pj_idx) = pj_pos {
        if static_mws[..pj_idx].iter().any(mw_is_async) {
            return None;
        }
    }
    if let Some(ca_idx) = ca_pos {
        if static_mws[..ca_idx].iter().any(mw_is_async) {
            return None;
        }
    }
    let post_positions: Vec<usize> = [lg_pos, tm_pos, et_pos, cp_pos, pj_pos, ca_pos]
        .into_iter()
        .flatten()
        .collect();
    if post_positions.len() >= 2 {
        let lo = *post_positions.iter().min().unwrap();
        let hi = *post_positions.iter().max().unwrap();
        if static_mws[lo + 1..hi].iter().any(|m| {
            m.cors.is_some()
                || !m.bearer_tokens.is_empty()
                || !m.basic_auths.is_empty()
                || !m.csrf_guards.is_empty()
                || !m.ip_restrictions.is_empty()
                || !m.some_guards.is_empty()
                || !m.method_overrides.is_empty()
                || !m.trailing_slashes.is_empty()
                || !m.custom_steps.is_empty()
                || !m.hono_validators.is_empty()
                || !m.z_validators.is_empty()
                || !m.body_limits.is_empty()
                || !m.jwt_auths.is_empty()
                || !m.mounts.is_empty()
        }) {
            return None;
        }
    }

    let matched_routes: Vec<(String, String, String)> = chain
        .iter()
        .filter_map(|id| official_mw.handler_route_meta.get(id).cloned())
        .collect();
    let valid_target_strs: Vec<&str> = valid_targets.iter().map(String::as_str).collect();
    let mut inlined = try_inline_dynamic_parts_full(
        last_code,
        params,
        jsx_ctx,
        active_renderer.as_ref(),
        &valid_target_strs,
        &promoted_vars,
        &known_string_vars,
        Some(official_mw),
        route_path,
        &matched_routes,
        inlined_not_found,
    )?;
    if !static_mws.is_empty()
        && matches!(inlined.kind, InlineKind::RedirectDynamic | InlineKind::RawResponse)
    {
        return None;
    }
    if inlined_uses_timing_metrics(&inlined) && total_timings == 0 {
        return None;
    }
    if static_mws.iter().any(|m| {
        m.trailing_slashes.iter().any(|ts| !ts.always_redirect)
    }) && (inlined.status == 404
        || inlined.steps.iter().any(|st| {
            matches!(st, InlinedStep::EarlyReturn(er) if er.res.status == 404)
                || matches!(st, InlinedStep::TryReturn { res, .. } | InlinedStep::TryCatchReturn { res, .. } if res.status == 404)
        }))
    {
        return None;
    }
    if total_method_not_alloweds > 0
        && (inlined.status == 404
            || matches!(inlined.kind, InlineKind::Throw)
            || inlined.steps.iter().any(|st| {
                matches!(st, InlinedStep::EarlyReturn(er) if er.res.status == 404)
                || matches!(st, InlinedStep::TryReturn { res, .. } | InlinedStep::TryCatchReturn { res, .. } if res.status == 404)
            }))
    {
        return None;
    }
    if super::inliner::contains_throw(&inlined) {
        let has_dyn_hdr_mw = static_mws.iter().any(|m| {
            m.cors.is_some()
                || !m.request_ids.is_empty()
                || m.language_detectors.iter().any(|ld| ld.cache_cookie.is_some())
        });
        let has_static_hdr_mw = static_mws.iter().any(|m| {
            !m.pre.is_empty()
                || !m.post.is_empty()
                || !m.post_delete.is_empty()
                || !m.loggers.is_empty()
                || !m.timings.is_empty()
                || !m.etags.is_empty()
                || !m.compresses.is_empty()
                || !m.caches.is_empty()
        });
        if has_dyn_hdr_mw || (has_static_hdr_mw && inlined_on_error.is_none()) {
            return None;
        }
    }
    if static_mws.iter().any(|m| !m.pre_dyn.is_empty()) {
        if matches!(
            inlined.kind,
            InlineKind::RedirectDynamic | InlineKind::RawResponse | InlineKind::Throw
        ) || super::inliner::contains_throw(&inlined)
            || !inlined
                .steps
                .iter()
                .all(|st| matches!(st, InlinedStep::Stmt(_)))
        {
            return None;
        }
        let mut combined_pre_dyn: Vec<(String, String, bool)> = Vec::new();
        for (mw_i, mw) in static_mws.iter().enumerate() {
            for (k, v_expr) in &mw.pre_dyn {
                // Skip if a later middleware sets a static `pre` or `post`/`post_delete` for the same non-Set-Cookie key
                if k != "set-cookie" {
                    let overridden_by_later_mw = static_mws[mw_i + 1..].iter().any(|later| {
                        later.pre.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                            || later.pre_dyn.iter().any(|(dk, _)| dk == k)
                    }) || static_mws.iter().any(|any_mw| {
                        any_mw.post.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                            || any_mw.post_delete.iter().any(|dk| dk.eq_ignore_ascii_case(k))
                    });
                    if overridden_by_later_mw {
                        continue;
                    }
                    let overridden_by_handler = inlined
                        .extra_headers
                        .iter()
                        .any(|(ek, _)| ek.eq_ignore_ascii_case(k))
                        || inlined
                            .dyn_headers
                            .iter()
                            .any(|(dk, _, app)| !*app && dk == k);
                    if overridden_by_handler {
                        continue;
                    }
                }
                combined_pre_dyn.push((k.clone(), v_expr.clone(), k == "set-cookie"));
            }
        }
        if !combined_pre_dyn.is_empty() {
            combined_pre_dyn.append(&mut inlined.dyn_headers);
            inlined.dyn_headers = combined_pre_dyn;
        }
    }
    if static_mws.iter().any(|m| {
        !m.z_validators.is_empty()
            || !m.jwt_auths.is_empty()
            || !m.mounts.is_empty()
            || m.custom_steps_is_async
            || m.custom_post_is_async
            || m.cors.as_ref().is_some_and(|c| c.origin.is_async())
            || m.csrf_guards.iter().any(|cg| cg.is_async())
            || m.hono_validators
                .iter()
                .any(|hv| hv.target == "json" || hv.is_async)
    }) {
        inlined.is_async = true;
    }
    Some((inlined, static_mws))
}

fn emit_custom_guard_return(
    res: &InlineResponse,
    _is_throw: bool,
    outer_mws: &[&StaticHeaderMw],
    mw_prefix: &str,
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
) -> Option<String> {
    let rewritten_res = InlineResponse {
        kind: res.kind.clone(),
        body_expr: res.body_expr.replace("__PYRIS_MW_", mw_prefix),
        status: res.status,
        status_expr: res.status_expr.as_ref().map(|s| s.replace("__PYRIS_MW_", mw_prefix)),
        extra_headers: res.extra_headers.clone(),
        dyn_headers: res.dyn_headers.clone(),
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
            request_ids: outer
                .request_ids
                .iter()
                .map(|r| RequestIdMw {
                    limit_length: r.limit_length,
                    header_name: r.header_name.clone(),
                })
                .collect(),
            ..Default::default()
        })
        .collect();
    build_inlined_return_stmt(&rewritten_res, &eff_mws, head_aware, header_pool, None)
}

fn emit_sync_404_guards(
    mw_val: &StaticHeaderMw,
    outer_refs: &[&StaticHeaderMw],
    nf_prefix: &str,
    ba_var: &str,
    header_pool: &mut FusedHeaderPool,
    guards: &mut Vec<String>,
) {
    let has_guard = mw_val
        .custom_steps
        .iter()
        .any(|s| matches!(s, CustomMwStep::Guard { .. }));
    if has_guard {
        let skip_all_setvars = vec![true; mw_val.custom_steps.len()];
        let mut pending_inline_header: Option<(String, String)> = None;
        for (step_idx, step) in mw_val.custom_steps.iter().enumerate() {
            match step {
                CustomMwStep::LocalConst { ident, expr } => {
                    if let Some(bare_hdr) = strip_header_nullish_undef(expr) {
                        if can_inline_header_const_into_next_guard(
                            &mw_val.custom_steps,
                            step_idx,
                            ident,
                            &skip_all_setvars,
                        ) {
                            pending_inline_header =
                                Some((ident.clone(), bare_hdr.to_string()));
                            continue;
                        }
                    }
                    let local_id = ident.replace("__PYRIS_MW_", nf_prefix);
                    let local_expr = expr.replace("__PYRIS_MW_", nf_prefix);
                    guards.push(format!("const {local_id} = {local_expr};"));
                }
                CustomMwStep::Stmt(stmt) => {
                    guards.push(stmt.replace("__PYRIS_MW_", nf_prefix));
                }
                CustomMwStep::Guard {
                    cond,
                    res,
                    is_throw,
                } => {
                    let cond_raw =
                        if let Some((inl_id, inl_expr)) = pending_inline_header.take() {
                            cond.replace(&inl_id, &inl_expr)
                        } else {
                            cond.clone()
                        };
                    let cond_js = cond_raw.replace("__PYRIS_MW_", nf_prefix);
                    if let Some(ret_stmt) = emit_custom_guard_return(
                        res,
                        *is_throw,
                        outer_refs,
                        nf_prefix,
                        false,
                        header_pool,
                    ) {
                        guards.push(format!("if ({cond_js}) {ret_stmt}"));
                    }
                }
                CustomMwStep::SetVar { .. } => {}
            }
        }
    }
    for tok in &mw_val.bearer_tokens {
        let mut h = BTreeMap::new();
        h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
        h.insert("www-authenticate".to_string(), "Bearer realm=\"\"".to_string());
        for outer in outer_refs {
            for (k, v) in &outer.pre {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
        for outer in outer_refs.iter().rev() {
            for (k, v) in &outer.post {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
            for k in &outer.post_delete {
                h.remove(&k.to_ascii_lowercase());
            }
        }
        let hdr = header_pool.intern(401, h);
        let expected = format!("Bearer {tok}");
        guards.push(format!(
            "if (request.headers.get(\"authorization\") !== {expected:?}) return new Response(\"Unauthorized\", {hdr});"
        ));
    }
    for (bi, ba) in mw_val.basic_auths.iter().enumerate() {
        let mut h = BTreeMap::new();
        h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
        let escaped_realm = ba.realm.replace('\\', "\\\\").replace('"', "\\\"");
        h.insert(
            "www-authenticate".to_string(),
            format!("Basic realm=\"{escaped_realm}\""),
        );
        for outer in outer_refs {
            for (k, v) in &outer.pre {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
        for outer in outer_refs.iter().rev() {
            for (k, v) in &outer.post {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
            for k in &outer.post_delete {
                h.remove(&k.to_ascii_lowercase());
            }
        }
        let hdr = header_pool.intern(401, h);
        let expected_full = format!("Basic {}", ba.expected_b64);
        let expected_b64 = &ba.expected_b64;
        let msg = &ba.invalid_message;
        let var = if bi == 0 {
            ba_var.to_string()
        } else {
            format!("{ba_var}_{bi}")
        };
        guards.push(format!(
            "const {var} = request.headers.get(\"authorization\"); if ({var} !== {expected_full:?} && (!{var} || !__BASIC_AUTH_RE.test({var}) || {var}.trim().slice(5).trim() !== {expected_b64:?})) return new Response({msg:?}, {hdr});"
        ));
    }
    for cg in &mw_val.csrf_guards {
        let mut h = BTreeMap::new();
        for outer in outer_refs {
            for (k, v) in &outer.pre {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
        for outer in outer_refs.iter().rev() {
            for (k, v) in &outer.post {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
            for k in &outer.post_delete {
                h.remove(&k.to_ascii_lowercase());
            }
        }
        let hdr = header_pool.intern(403, h);
        guards.push(emit_csrf_guard_js(cg, &hdr, false));
    }
    for (ii, ir) in mw_val.ip_restrictions.iter().enumerate() {
        let mut h = BTreeMap::new();
        for outer in outer_refs {
            for (k, v) in &outer.pre {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
        h.entry("content-type".to_string())
            .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
        for outer in outer_refs.iter().rev() {
            for (k, v) in &outer.post {
                h.insert(k.to_ascii_lowercase(), v.clone());
            }
            for k in &outer.post_delete {
                h.remove(&k.to_ascii_lowercase());
            }
        }
        let hdr = header_pool.intern(403, h);
        guards.push(emit_ip_restriction_guard_js(ir, &hdr, ii));
    }
    for (si, branches) in mw_val.some_guards.iter().enumerate() {
        guards.push(emit_some_guard_js(branches, outer_refs, header_pool, si));
    }
}

fn emit_nested_404_level(
    levels: &[(String, Vec<StaticHeaderMw>)],
    level_idx: usize,
    outer_chain: &[StaticHeaderMw],
    parent_headers: &BTreeMap<String, String>,
    group_idx: usize,
    header_pool: &mut FusedHeaderPool,
) -> Option<String> {
    let (path_raw, level_mws) = &levels[level_idx];
    let mut cur_chain: Vec<StaticHeaderMw> = outer_chain
        .iter()
        .map(|g| StaticHeaderMw {
            pre: g.pre.clone(),
            post: g.post.clone(),
            post_delete: g.post_delete.clone(),
            ..Default::default()
        })
        .collect();
    let mut stmts: Vec<String> = Vec::new();
    for (sub_i, mw_val) in level_mws.iter().enumerate() {
        let outer_refs: Vec<&StaticHeaderMw> = cur_chain.iter().collect();
        let nf_prefix = format!("__pyris_nfg{group_idx}_{level_idx}_{sub_i}_");
        let ba_var = format!("__bag{group_idx}_{level_idx}_{sub_i}");
        emit_sync_404_guards(
            mw_val,
            &outer_refs,
            &nf_prefix,
            &ba_var,
            header_pool,
            &mut stmts,
        );
        cur_chain.push(StaticHeaderMw {
            pre: mw_val.pre.clone(),
            post: mw_val.post.clone(),
            post_delete: mw_val.post_delete.clone(),
            ..Default::default()
        });
    }
    let cur_headers = fuse_static_mws_headers(&cur_chain, Some("text/plain; charset=UTF-8"));
    let inner_stmt = if level_idx + 1 < levels.len() {
        emit_nested_404_level(
            levels,
            level_idx + 1,
            &cur_chain,
            &cur_headers,
            group_idx,
            header_pool,
        )
    } else {
        None
    };
    if let Some(inner) = inner_stmt {
        stmts.push(inner);
    }
    let headers_differ = cur_headers != *parent_headers;
    if stmts.is_empty() && !headers_differ {
        return None;
    }
    if headers_differ {
        let cur_404_hdr = if cur_headers.is_empty() {
            "__NOT_FOUND_404".to_string()
        } else {
            header_pool.intern(404, cur_headers)
        };
        stmts.push(format!(
            "return new Response(\"404 Not Found\", {cur_404_hdr});"
        ));
    }
    let cond = if let Some(prefix) = path_raw.strip_suffix("/*") {
        let prefix_slash = format!("{prefix}/");
        format!("pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})")
    } else {
        format!("pathname === {path_raw:?}")
    };
    if stmts.len() == 1 && stmts[0].starts_with("return ") {
        Some(format!("if ({cond}) {}", stmts[0]))
    } else {
        Some(format!("if ({cond}) {{ {} }}", stmts.join(" ")))
    }
}

fn is_js_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn contains_js_ident(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let end = abs + ident.len();
        let prev_ok = abs == 0 || !is_js_ident_byte(bytes[abs - 1]);
        let next_ok = end == bytes.len() || !is_js_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Strips redundant `?? undefined` from `(request.headers.get("...") ?? undefined)`.
fn strip_header_nullish_undef(expr: &str) -> Option<&str> {
    let s = expr.trim();
    let inner = s
        .strip_prefix('(')
        .and_then(|t| t.strip_suffix(')'))
        .unwrap_or(s)
        .trim();
    let base = inner.strip_suffix("?? undefined")?.trim();
    if base.starts_with("request.headers.get(") && base.ends_with(')') {
        Some(base)
    } else {
        None
    }
}

/// Computes `(const_folded, alias_folded)` for `CustomMwStep::SetVar` steps:
/// - `const_folded[idx]`: SetVar was constant-folded to a string literal.
/// - `alias_folded[idx]`: SetVar directly aliases an earlier `LocalConst` identifier (no `__pyris_var_N` copy needed).
fn compute_const_folded_setvars(steps: &[CustomMwStep]) -> (Vec<bool>, Vec<bool>) {
    let mut const_folded = vec![false; steps.len()];
    let mut alias_folded = vec![false; steps.len()];
    let mut const_strings: HashMap<String, String> = HashMap::new();
    let mut local_consts: HashSet<String> = HashSet::new();
    for (idx, step) in steps.iter().enumerate() {
        match step {
            CustomMwStep::LocalConst { ident, expr } => {
                local_consts.insert(ident.clone());
                if let Some(lit) = super::json_aot::extract_js_string_literal(expr) {
                    const_strings.insert(ident.clone(), lit);
                }
            }
            CustomMwStep::Guard { cond, .. } => {
                if let Some((id, lit)) = super::json_aot::extract_guarded_string_eq(cond) {
                    const_strings.insert(id, lit);
                }
            }
            CustomMwStep::SetVar { expr, .. } => {
                let trimmed = expr.trim();
                if const_strings.contains_key(trimmed)
                    || super::json_aot::extract_js_string_literal(expr).is_some()
                {
                    const_folded[idx] = true;
                } else if local_consts.contains(trimmed) {
                    alias_folded[idx] = true;
                }
            }
            CustomMwStep::Stmt(_) => {}
        }
    }
    (const_folded, alias_folded)
}

/// Returns `true` if `LocalConst` at `idx` (`request.headers.get(...) ?? undefined`) is ONLY
/// consumed by the immediately following `Guard` (`ident !== "lit"` or `!ident`), so we can
/// inline the bare `request.headers.get(...)` directly into the guard and drop the `const`.
fn can_inline_header_const_into_next_guard(
    steps: &[CustomMwStep],
    idx: usize,
    ident: &str,
    skip_setvars: &[bool],
) -> bool {
    let Some(CustomMwStep::Guard { cond, res, .. }) = steps.get(idx + 1) else {
        return false;
    };
    let guard_uses_only_null_insensitive = super::json_aot::extract_guarded_string_eq(cond)
        .is_some_and(|(id, _)| id == ident)
        || cond.trim() == format!("!{ident}");
    if !guard_uses_only_null_insensitive || contains_js_ident(&res.body_expr, ident) {
        return false;
    }
    for (j, later) in steps.iter().enumerate().skip(idx + 2) {
        let used = match later {
            CustomMwStep::LocalConst { expr, .. } | CustomMwStep::Stmt(expr) => {
                contains_js_ident(expr, ident)
            }
            CustomMwStep::SetVar { expr, .. } => {
                !skip_setvars[j] && contains_js_ident(expr, ident)
            }
            CustomMwStep::Guard { cond, res, .. } => {
                contains_js_ident(cond, ident) || contains_js_ident(&res.body_expr, ident)
            }
        };
        if used {
            return false;
        }
    }
    true
}

/// Rewrites `hono/validator("header" | "cookie" | "param", (v, c) => ...)` when `v` is only accessed
/// via safe static property reads (`v.foo` or `v["foo"]`), eliminating `Object.fromEntries(request.headers)`,
/// `__pyris_cookies_obj(request)`, and `{ param: ... }` object allocations.
fn emit_fast_decode(expr: &str, safe_raw: bool) -> String {
    if safe_raw {
        expr.to_string()
    } else if expr.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        format!("({expr}.indexOf(\"%\") === -1 ? {expr} : __pyris_decode({expr}))")
    } else {
        format!("__pyris_decode({expr})")
    }
}

pub(super) fn try_rewrite_validator_static_access(
    inner_stmts: &[String],
    val_var: &str,
    target: &str,
    hv_prefix: &str,
    param_exprs: Option<&HashMap<String, (String, bool)>>,
) -> Option<(Vec<String>, String)> {
    use oxc_ast::ast::{
        AssignmentTarget, Expression, ObjectPropertyKind, PropertyKey, Statement, UnaryOperator,
    };

    fn walk_stmt(
        stmt: &Statement<'_>,
        val_var: &str,
        refs: &mut Vec<(usize, usize, String)>,
    ) -> bool {
        match stmt {
            Statement::BlockStatement(blk) => {
                blk.body.iter().all(|s| walk_stmt(s, val_var, refs))
            }
            Statement::VariableDeclaration(vd) => vd.declarations.iter().all(|d| {
                d.init
                    .as_ref()
                    .is_none_or(|e| walk_expr(e, val_var, refs))
            }),
            Statement::ExpressionStatement(es) => walk_expr(&es.expression, val_var, refs),
            Statement::ReturnStatement(rs) => rs
                .argument
                .as_ref()
                .is_none_or(|e| walk_expr(e, val_var, refs)),
            Statement::IfStatement(ifs) => {
                walk_expr(&ifs.test, val_var, refs)
                    && walk_stmt(&ifs.consequent, val_var, refs)
                    && ifs
                        .alternate
                        .as_ref()
                        .is_none_or(|a| walk_stmt(a, val_var, refs))
            }
            _ => false,
        }
    }

    fn walk_expr(
        expr: &Expression<'_>,
        val_var: &str,
        refs: &mut Vec<(usize, usize, String)>,
    ) -> bool {
        use oxc_span::GetSpan;
        match expr {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_) => true,
            Expression::Identifier(id) => id.name.as_str() != val_var,
            Expression::ParenthesizedExpression(p) => walk_expr(&p.expression, val_var, refs),
            Expression::UnaryExpression(u) => {
                if u.operator == UnaryOperator::Delete {
                    return false;
                }
                walk_expr(&u.argument, val_var, refs)
            }
            Expression::BinaryExpression(b) => {
                walk_expr(&b.left, val_var, refs) && walk_expr(&b.right, val_var, refs)
            }
            Expression::LogicalExpression(l) => {
                walk_expr(&l.left, val_var, refs) && walk_expr(&l.right, val_var, refs)
            }
            Expression::ConditionalExpression(c) => {
                walk_expr(&c.test, val_var, refs)
                    && walk_expr(&c.consequent, val_var, refs)
                    && walk_expr(&c.alternate, val_var, refs)
            }
            Expression::SequenceExpression(s) => {
                s.expressions.iter().all(|e| walk_expr(e, val_var, refs))
            }
            Expression::AwaitExpression(a) => walk_expr(&a.argument, val_var, refs),
            Expression::NewExpression(n) => {
                walk_expr(&n.callee, val_var, refs)
                    && n.arguments
                        .iter()
                        .all(|a| a.as_expression().is_some_and(|e| walk_expr(e, val_var, refs)))
            }
            Expression::CallExpression(c) => {
                walk_expr(&c.callee, val_var, refs)
                    && c.arguments
                        .iter()
                        .all(|a| a.as_expression().is_some_and(|e| walk_expr(e, val_var, refs)))
            }
            Expression::ArrayExpression(a) => a.elements.iter().all(|el| {
                el.as_expression()
                    .is_some_and(|e| walk_expr(e, val_var, refs))
            }),
            Expression::ObjectExpression(o) => o.properties.iter().all(|prop| match prop {
                ObjectPropertyKind::ObjectProperty(p) => {
                    let key_ok = match &p.key {
                        PropertyKey::StaticIdentifier(_)
                        | PropertyKey::StaticStringLiteral(_)
                        | PropertyKey::StringLiteral(_)
                        | PropertyKey::NumericLiteral(_) => true,
                        _ => false,
                    };
                    key_ok && walk_expr(&p.value, val_var, refs)
                }
                ObjectPropertyKind::SpreadProperty(sp) => walk_expr(&sp.argument, val_var, refs),
                ObjectPropertyKind::MethodProperty(_) => false,
            }),
            Expression::TemplateLiteral(t) => {
                t.expressions.iter().all(|e| walk_expr(e, val_var, refs))
            }
            Expression::AssignmentExpression(a) => {
                let left_ok = match &a.left {
                    AssignmentTarget::AssignmentTargetIdentifier(id) => id.name.as_str() != val_var,
                    _ => false,
                };
                left_ok && walk_expr(&a.right, val_var, refs)
            }
            Expression::StaticMemberExpression(mem) => {
                if let Expression::Identifier(id) = &mem.object {
                    if id.name.as_str() == val_var {
                        let span = mem.span();
                        refs.push((
                            span.start as usize,
                            span.end as usize,
                            mem.property.name.as_str().to_string(),
                        ));
                        return true;
                    }
                }
                walk_expr(&mem.object, val_var, refs)
            }
            Expression::ComputedMemberExpression(mem) => {
                if let Expression::Identifier(id) = &mem.object {
                    if id.name.as_str() == val_var {
                        let Expression::StringLiteral(s) = &mem.expression else {
                            return false;
                        };
                        let Some(key) = s.value.as_str() else {
                            return false;
                        };
                        let span = mem.span();
                        refs.push((span.start as usize, span.end as usize, key.to_string()));
                        return true;
                    }
                }
                walk_expr(&mem.object, val_var, refs) && walk_expr(&mem.expression, val_var, refs)
            }
            _ => false,
        }
    }

    let joined = inner_stmts.join(" ");
    let prefix = "function __pyris_hv_chk() { ";
    let suffix = " }";
    let wrapped = format!("{prefix}{joined}{suffix}");
    let allocator = oxc_allocator::Allocator::default();
    let parsed = oxc_parser::Parser::new(&allocator, &wrapped, oxc_span::SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::FunctionDeclaration(func) = &parsed.program.body[0] else {
        return None;
    };
    let body = func.body.as_ref()?;
    let mut refs: Vec<(usize, usize, String)> = Vec::new();
    for s in &body.statements {
        if !walk_stmt(s, val_var, &mut refs) {
            return None;
        }
    }

    let mut counts: HashMap<String, usize> = HashMap::new();
    for (_, _, key) in &refs {
        if target == "header" && key.as_str() != key.to_ascii_lowercase() {
            return None;
        }
        if target == "query"
            && (key.contains('%') || key.contains('+') || key.contains('&') || key.contains('='))
        {
            return None;
        }
        if matches!(
            key.as_str(),
            "__proto__"
                | "constructor"
                | "toString"
                | "valueOf"
                | "hasOwnProperty"
                | "isPrototypeOf"
                | "propertyIsEnumerable"
                | "toLocaleString"
        ) {
            return None;
        }
        *counts.entry(key.clone()).or_insert(0) += 1;
    }
    if counts.len() > 4 {
        return None;
    }

    let mut prelude_stmts: Vec<String> = Vec::new();
    let mut key_exprs: HashMap<String, String> = HashMap::new();
    let mut field_idx = 0usize;
    for (_, _, key) in &refs {
        if key_exprs.contains_key(key) {
            continue;
        }
        let (lookup, cheap) = match target {
            "header" => (format!("(request.headers.get({key:?}) ?? undefined)"), false),
            "cookie" => (format!("__pyris_get_cookie(request, {key:?})"), false),
            "query" => (
                format!("__pyris_query_val(__url, __queryStart, {key:?})"),
                false,
            ),
            "param" => {
                if let Some((expr, safe_raw)) = param_exprs.and_then(|m| m.get(key)) {
                    (emit_fast_decode(expr, *safe_raw), *safe_raw)
                } else {
                    ("undefined".to_string(), true)
                }
            }
            _ => return None,
        };
        if counts[key] >= 2 && !cheap {
            let local_name = format!("{hv_prefix}f{field_idx}");
            field_idx += 1;
            prelude_stmts.push(format!("const {local_name} = {lookup};"));
            key_exprs.insert(key.clone(), local_name);
        } else {
            key_exprs.insert(key.clone(), lookup);
        }
    }

    refs.sort_by_key(|(s, _, _)| *s);
    let mut out = String::with_capacity(wrapped.len());
    let mut cursor = prefix.len();
    let end_limit = wrapped.len() - suffix.len();
    for (s, e, key) in refs {
        if s < cursor || e > end_limit {
            return None;
        }
        out.push_str(&wrapped[cursor..s]);
        out.push_str(&key_exprs[&key]);
        cursor = e;
    }
    out.push_str(&wrapped[cursor..end_limit]);
    if target == "header" {
        out = super::inliner::simplify_header_coalesce(&out);
        // Round 44: Strip redundant `?? undefined` on `const <id> = (request.headers.get("...") ?? undefined);`
        // when immediately followed by `if (!<id>) return ...;` or `if (<id> !== "lit") return ...;`
        // and the guard return does not reference `<id>`.
        let trimmed = out.trim_start();
        if let Some(after_const) = trimmed.strip_prefix("const ") {
            if let Some((lhs, rest_after_eq)) = after_const.split_once(" = ") {
                let ident = lhs.trim();
                if !ident.is_empty()
                    && ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                {
                    if let Some((init_expr, after_semi)) = rest_after_eq.split_once(';') {
                        if let Some(base) = strip_header_nullish_undef(init_expr) {
                            let guard_str = after_semi.trim_start();
                            if let Some(after_if) = guard_str.strip_prefix("if (") {
                                if let Some((cond, after_cond)) = after_if.split_once(") return ") {
                                    let cond_t = cond.trim();
                                    let is_null_insensitive_guard = cond_t == format!("!{ident}")
                                        || super::json_aot::extract_guarded_string_eq(cond_t)
                                            .is_some_and(|(id, _)| id == ident);
                                    if is_null_insensitive_guard {
                                        if let Some((ret_expr, _)) = after_cond.split_once(';') {
                                            if !contains_js_ident(ret_expr, ident) {
                                                out = format!("const {ident} = {base};{after_semi}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Some((prelude_stmts, out))
}

fn emit_timeout_504_hdr(
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> String {
    let mut h = BTreeMap::new();
    for outer in outer_mws {
        for (k, v) in &outer.pre {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    h.entry("content-type".to_string())
        .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
    for outer in outer_mws.iter().rev() {
        for (k, v) in &outer.post {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &outer.post_delete {
            h.remove(&k.to_ascii_lowercase());
        }
    }
    header_pool.intern(504, h)
}

fn emit_logger_pre_stmt(lg: &LoggerMw) -> (String, String) {
    emit_logger_pre_stmt_inner(lg)
}

/// Extract static object literal `{ "X-Foo": request.headers.get("x-foo") ?? undefined, ... }`
/// when a `zValidator("header", z.object({ ... }))` schema is an inline `z.object(...)` (optionally
/// chained with non-strict wrappers like `.transform()`, `.pipe()`, `.refine()`, `.superRefine()`,
/// `.readonly()`, `.describe()`, `.meta()`, `.brand()`) with <= 8 static keys.
/// Bails out (`None`) on `.strict()`, `.passthrough()`, `.catchall()`, or variable schema references
/// so `__pyris_zval_hdr(request, schema)` preserves exact full-header dictionary semantics.
fn try_extract_static_zod_header_obj(schema_expr: &str) -> Option<String> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey, Statement};

    fn peel_to_z_object<'a>(mut expr: &'a Expression<'a>) -> Option<&'a oxc_ast::ast::ObjectExpression<'a>> {
        loop {
            while let Expression::ParenthesizedExpression(p) = expr {
                expr = &p.expression;
            }
            let Expression::CallExpression(call) = expr else {
                return None;
            };
            let mut callee = &call.callee;
            while let Expression::ParenthesizedExpression(p) = callee {
                callee = &p.expression;
            }
            let Expression::StaticMemberExpression(mem) = callee else {
                return None;
            };
            let method = mem.property.name.as_str();
            let mut recv = &mem.object;
            while let Expression::ParenthesizedExpression(p) = recv {
                recv = &p.expression;
            }
            if method == "object" {
                if matches!(recv, Expression::Identifier(_)) && call.arguments.len() == 1 {
                    let mut arg = call.arguments[0].as_expression()?;
                    while let Expression::ParenthesizedExpression(p) = arg {
                        arg = &p.expression;
                    }
                    if let Expression::ObjectExpression(obj) = arg {
                        return Some(obj);
                    }
                }
                return None;
            }
            if matches!(
                method,
                "transform"
                    | "pipe"
                    | "refine"
                    | "superRefine"
                    | "check"
                    | "overwrite"
                    | "readonly"
                    | "describe"
                    | "meta"
                    | "brand"
            ) {
                expr = recv;
                continue;
            }
            return None;
        }
    }

    let wrapped = format!("({schema_expr});");
    let alloc = oxc_allocator::Allocator::default();
    let parsed = oxc_parser::Parser::new(&alloc, &wrapped, oxc_span::SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let obj = peel_to_z_object(&stmt.expression)?;
    if obj.properties.is_empty() || obj.properties.len() > 8 {
        return None;
    }
    let mut seen_lower = HashSet::<String>::new();
    let mut fields = Vec::with_capacity(obj.properties.len());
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
        if key.is_empty() {
            return None;
        }
        let lower = key.to_ascii_lowercase();
        if !seen_lower.insert(lower.clone()) {
            return None;
        }
        fields.push(format!("{key:?}: request.headers.get({lower:?}) ?? void 0"));
    }
    Some(format!("{{ {} }}", fields.join(", ")))
}

fn emit_logger_pre_stmt_inner(lg: &LoggerMw) -> (String, String) {
    if lg.fn_expr == "console.log" {
        (
            "const __lp = __url.slice(__url.indexOf(\"/\", 8)); console.log(`<-- ${method} ${__lp}`); const __lt = Date.now();".to_string(),
            "console.log".to_string(),
        )
    } else {
        (
            format!(
                "const __lp = __url.slice(__url.indexOf(\"/\", 8)); const __lf = {}; __lf(`<-- ${{method}} ${{__lp}}`); const __lt = Date.now();",
                lg.fn_expr
            ),
            "__lf".to_string(),
        )
    }
}

fn inlined_uses_timing_metrics(inlined: &InlineResponse) -> bool {
    if inlined.body_expr.contains("__pyris_tm_") {
        return true;
    }
    if inlined.preamble.iter().any(|p| p.contains("__pyris_tm_")) {
        return true;
    }
    inlined.steps.iter().any(|s| match s {
        InlinedStep::Stmt(st) => st.contains("__pyris_tm_"),
        InlinedStep::EarlyReturn(er) => {
            er.cond.contains("__pyris_tm_")
                || er.stmts.iter().any(|st| st.contains("__pyris_tm_"))
                || inlined_uses_timing_metrics(&er.res)
        }
        InlinedStep::TryReturn { stmts, res, .. } => {
            stmts.iter().any(|st| st.contains("__pyris_tm_")) || inlined_uses_timing_metrics(res)
        }
        InlinedStep::TryCatchReturn {
            stmts,
            catch_stmts,
            res,
            ..
        } => {
            stmts.iter().any(|st| st.contains("__pyris_tm_"))
                || catch_stmts.iter().any(|st| st.contains("__pyris_tm_"))
                || inlined_uses_timing_metrics(res)
        }
    })
}

fn emit_timing_setup_and_finish(
    tm: &TimingMw,
    uses_metrics: bool,
    res_var: &str,
) -> (Option<String>, Option<String>) {
    if !tm.enabled {
        let setup = if uses_metrics {
            Some("const __tm = { h: [], t: new Map() };".to_string())
        } else {
            None
        };
        return (setup, None);
    }
    let tao_js = match &tm.cross_origin {
        Some(s) => format!("{s:?}"),
        None => "null".to_string(),
    };
    if uses_metrics {
        let setup = if tm.total {
            format!(
                "const __tm = {{ h: [], t: new Map() }}; __pyris_tm_start(__tm, \"total\", {:?});",
                tm.total_description
            )
        } else {
            "const __tm = { h: [], t: new Map() };".to_string()
        };
        let finish = format!(
            "__pyris_timing_finish({res_var}, __tm, {}, {}, {tao_js})",
            tm.total, tm.auto_end
        );
        (Some(setup), Some(finish))
    } else {
        let esc_desc = tm
            .total_description
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let setup = if tm.total {
            Some("const __tt = performance.now();".to_string())
        } else {
            None
        };
        let t0_arg = if tm.total { "__tt" } else { "null" };
        let finish = format!("__pyris_timing_end({res_var}, {t0_arg}, {esc_desc:?}, {tao_js})");
        (setup, Some(finish))
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_inlined_response_with_mws(
    out: &mut String,
    indent: &str,
    inlined: &InlineResponse,
    mws: &[StaticHeaderMw],
    params: &[TrieParam],
    head_aware: bool,
    known_method: Option<&str>,
    header_pool: &mut FusedHeaderPool,
    async_catch: &str,
    inlined_on_error: Option<&InlineResponse>,
) -> bool {
    let mut auth_guards = Vec::new();
    let mut async_guards = Vec::new();
    let mut entered_async = false;
    let mut var_idx = 0usize;
    let mut hoisted_let_decls: Vec<String> = Vec::new();
    let mut custom_post_splits: Vec<(usize, usize, bool)> = Vec::new();
    let mut logger_info: Option<(usize, usize, &LoggerMw)> = None;
    let mut timing_info: Option<(usize, usize, &TimingMw)> = None;
    let mut etag_info: Option<(usize, usize, &EtagMw)> = None;
    let mut compress_info: Option<(usize, usize, &CompressMw)> = None;
    let mut cache_info: Option<(usize, usize, &CacheMw)> = None;
    let mut pretty_json_info: Option<(usize, usize, &PrettyJsonMw)> = None;
    let mut min_timeout: Option<(usize, u64)> = None;
    for (mw_idx, mw) in mws.iter().enumerate() {
        let mw_prefix = format!("__pyris_m{mw_idx}_");
        let mut post_expr_scan = String::new();
        for cps in &mw.custom_post_steps {
            cps.push_all_exprs(&mut post_expr_scan);
        }
        let post_expr_renamed = post_expr_scan.replace("__PYRIS_MW_", &mw_prefix);
        if let Some(lg) = mw.loggers.first() {
            logger_info = Some((mw_idx, auth_guards.len(), lg));
        }
        if let Some(tm) = mw.timings.first() {
            timing_info = Some((mw_idx, auth_guards.len(), tm));
        }
        if let Some(et) = mw.etags.first() {
            etag_info = Some((mw_idx, auth_guards.len(), et));
        }
        if let Some(cp) = mw.compresses.first() {
            compress_info = Some((mw_idx, auth_guards.len(), cp));
        }
        if let Some(ca) = mw.caches.first() {
            cache_info = Some((mw_idx, auth_guards.len(), ca));
        }
        if let Some(pj) = mw.pretty_jsons.first() {
            let definitely_non_json = matches!(
                inlined.kind,
                InlineKind::Text
                    | InlineKind::Html
                    | InlineKind::RedirectStatic(_)
                    | InlineKind::RedirectDynamic
            ) && !inlined
                .extra_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("json"))
                && !mws.iter().any(|m| {
                    m.pre.iter().chain(m.post.iter()).any(|(k, v)| {
                        k.eq_ignore_ascii_case("content-type")
                            && v.to_ascii_lowercase().contains("json")
                    })
                });
            if !definitely_non_json {
                pretty_json_info = Some((mw_idx, auth_guards.len(), pj));
            }
        }
        for to in &mw.timeouts {
            if min_timeout.is_none_or(|(_, cur)| to.duration_ms < cur) {
                min_timeout = Some((mw_idx, to.duration_ms));
            }
        }
        for rid in &mw.request_ids {
            let target = if entered_async {
                &mut async_guards
            } else {
                &mut auth_guards
            };
            target.push(emit_request_id_stmt(rid));
        }
        for ld in &mw.language_detectors {
            let target = if entered_async {
                &mut async_guards
            } else {
                &mut auth_guards
            };
            target.push(emit_language_detect_stmt(ld));
        }
        let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
        if let Some(cm) = &mw.cors {
            if let CorsOrigin::Dynamic {
                expr_js, is_async, ..
            } = &cm.origin
            {
                if *is_async {
                    entered_async = true;
                }
                let target = if entered_async {
                    &mut async_guards
                } else {
                    &mut auth_guards
                };
                let eval = expr_js.replace("__PYRIS_CORS_ORIGIN__", "__pyris_co_in");
                target.push(format!(
                    "const __pyris_co_in = request.headers.get(\"origin\") || \"\"; const __pyris_co = {eval};"
                ));
            }
            if known_method.is_none() || known_method == Some("OPTIONS") {
                let precomputed = matches!(cm.origin, CorsOrigin::Dynamic { .. });
                let ret = emit_cors_preflight_return_ex(
                    cm,
                    &outer_refs,
                    header_pool,
                    Some(async_catch),
                    precomputed,
                );
                let target = if entered_async {
                    &mut async_guards
                } else {
                    &mut auth_guards
                };
                if known_method == Some("OPTIONS") {
                    target.push(ret);
                } else {
                    target.push(format!("if (method === \"OPTIONS\") {ret}"));
                }
            }
        }
        let (folded_setvars, alias_setvars) = compute_const_folded_setvars(&mw.custom_steps);
        let mut pending_inline_header: Option<(String, String)> = None;
        for (step_idx, step) in mw.custom_steps.iter().enumerate() {
            // Round 34: Per-step sync/async split — only enter async IIFE at the first
            // step requiring an async/try-catch boundary.
            if mw.custom_steps_is_async
                && mw
                    .custom_steps_first_async_idx
                    .is_some_and(|first| step_idx >= first)
            {
                entered_async = true;
            }
            let target_guards = if entered_async {
                &mut async_guards
            } else {
                &mut auth_guards
            };
            match step {
                CustomMwStep::LocalConst { ident, expr } => {
                    let local_id = ident.replace("__PYRIS_MW_", &mw_prefix);
                    let used_in_post = !mw.custom_post_steps.is_empty()
                        && crate::jsx_aot::contains_ident(&post_expr_renamed, &local_id);
                    if !used_in_post && mw.pre_dyn.is_empty() {
                        if let Some(bare_hdr) = strip_header_nullish_undef(expr) {
                            if can_inline_header_const_into_next_guard(
                                &mw.custom_steps,
                                step_idx,
                                ident,
                                &folded_setvars,
                            ) {
                                pending_inline_header =
                                    Some((ident.clone(), bare_hdr.to_string()));
                                continue;
                            }
                        }
                    }
                    let local_expr = expr.replace("__PYRIS_MW_", &mw_prefix);
                    if used_in_post {
                        hoisted_let_decls.push(format!("let {local_id};"));
                        target_guards.push(format!("{local_id} = {local_expr};"));
                    } else {
                        target_guards.push(format!("const {local_id} = {local_expr};"));
                    }
                }
                CustomMwStep::Stmt(s) => {
                    target_guards.push(s.replace("__PYRIS_MW_", &mw_prefix));
                }
                CustomMwStep::SetVar { expr, .. } => {
                    if !folded_setvars[step_idx] && !alias_setvars[step_idx] {
                        let val_expr = expr.replace("__PYRIS_MW_", &mw_prefix);
                        target_guards.push(format!("const __pyris_var_{var_idx} = {val_expr};"));
                        var_idx += 1;
                    }
                }
                CustomMwStep::Guard {
                    cond,
                    res,
                    is_throw,
                } => {
                    let cond_raw = if let Some((inl_id, inl_expr)) = pending_inline_header.take() {
                        cond.replace(&inl_id, &inl_expr)
                    } else {
                        cond.clone()
                    };
                    let cond_js = cond_raw.replace("__PYRIS_MW_", &mw_prefix);
                    let Some(ret_stmt) = emit_custom_guard_return(
                        res,
                        *is_throw,
                        &outer_refs,
                        &mw_prefix,
                        head_aware,
                        header_pool,
                    ) else {
                        return false;
                    };
                    target_guards.push(format!("if ({cond_js}) {ret_stmt}"));
                }
            }
        }
        if mw.custom_steps_is_async {
            entered_async = true;
        }
        let target_guards = if entered_async {
            &mut async_guards
        } else {
            &mut auth_guards
        };
        for tok in &mw.bearer_tokens {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
            h.insert("www-authenticate".to_string(), "Bearer realm=\"\"".to_string());
            for outer in &mws[..mw_idx] {
                for (k, v) in &outer.pre {
                    h.insert(k.to_ascii_lowercase(), v.clone());
                }
            }
            for outer in mws[..mw_idx].iter().rev() {
                for (k, v) in &outer.post {
                    h.insert(k.to_ascii_lowercase(), v.clone());
                }
                for k in &outer.post_delete {
                    h.remove(&k.to_ascii_lowercase());
                }
            }
            let hdr = header_pool.intern(401, h);
            let expected = format!("Bearer {tok}");
            target_guards.push(format!(
                "if (request.headers.get(\"authorization\") !== {expected:?}) return new Response(\"Unauthorized\", {hdr});"
            ));
        }
        for ba in &mw.basic_auths {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
            let escaped_realm = ba.realm.replace('\\', "\\\\").replace('"', "\\\"");
            h.insert(
                "www-authenticate".to_string(),
                format!("Basic realm=\"{escaped_realm}\""),
            );
            for outer in &mws[..mw_idx] {
                for (k, v) in &outer.pre {
                    h.insert(k.to_ascii_lowercase(), v.clone());
                }
            }
            for outer in mws[..mw_idx].iter().rev() {
                for (k, v) in &outer.post {
                    h.insert(k.to_ascii_lowercase(), v.clone());
                }
                for k in &outer.post_delete {
                    h.remove(&k.to_ascii_lowercase());
                }
            }
            let hdr = header_pool.intern(401, h);
            let expected_full = format!("Basic {}", ba.expected_b64);
            let expected_b64 = &ba.expected_b64;
            let msg = &ba.invalid_message;
            if mw.basic_auths.len() == 1 {
                target_guards.push(format!(
                    "const __ba{mw_idx} = request.headers.get(\"authorization\"); if (__ba{mw_idx} !== {expected_full:?} && (!__ba{mw_idx} || !__BASIC_AUTH_RE.test(__ba{mw_idx}) || __ba{mw_idx}.trim().slice(5).trim() !== {expected_b64:?})) return new Response({msg:?}, {hdr});"
                ));
            } else {
                target_guards.push(format!(
                    "{{ const __ba = request.headers.get(\"authorization\"); if (__ba !== {expected_full:?} && (!__ba || !__BASIC_AUTH_RE.test(__ba) || __ba.trim().slice(5).trim() !== {expected_b64:?})) return new Response({msg:?}, {hdr}); }}"
                ));
            }
        }
        // Round 21 + 32: Compile-time GET/HEAD/OPTIONS no-op elimination & known-method check skip for hono/csrf
        let is_csrf_safe =
            head_aware || matches!(known_method, Some("GET" | "HEAD" | "OPTIONS"));
        let skip_csrf_method_check =
            matches!(known_method, Some(m) if m != "GET" && m != "HEAD" && m != "OPTIONS");
        if !is_csrf_safe {
            for (ci, cg) in mw.csrf_guards.iter().enumerate() {
                if cg.is_async() {
                    entered_async = true;
                }
                let mut h = BTreeMap::new();
                for outer in &mws[..mw_idx] {
                    for (k, v) in &outer.pre {
                        h.insert(k.to_ascii_lowercase(), v.clone());
                    }
                }
                for outer in mws[..mw_idx].iter().rev() {
                    for (k, v) in &outer.post {
                        h.insert(k.to_ascii_lowercase(), v.clone());
                    }
                    for k in &outer.post_delete {
                        h.remove(&k.to_ascii_lowercase());
                    }
                }
                let hdr = header_pool.intern(403, h);
                let csrf_res = InlineResponse {
                    kind: InlineKind::Body,
                    body_expr: "\"Forbidden\"".to_string(),
                    status: 403,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: false,
                    is_async: false,
                };
                let ret_403 = emit_custom_guard_return(
                    &csrf_res,
                    true,
                    &outer_refs,
                    "",
                    false,
                    header_pool,
                )
                .unwrap_or_else(|| format!("return new Response(\"Forbidden\", {hdr});"));
                let csrf_target = if entered_async {
                    &mut async_guards
                } else {
                    &mut auth_guards
                };
                csrf_target.push(emit_csrf_guard_js_with_ret(
                    cg,
                    &ret_403,
                    skip_csrf_method_check,
                    mw_idx * 16 + ci,
                ));
            }
        }
        let target_guards = if entered_async {
            &mut async_guards
        } else {
            &mut auth_guards
        };
        for (ii, ir) in mw.ip_restrictions.iter().enumerate() {
            let mut h = BTreeMap::new();
            for outer in &mws[..mw_idx] {
                for (k, v) in &outer.pre {
                    h.insert(k.to_ascii_lowercase(), v.clone());
                }
            }
            h.entry("content-type".to_string())
                .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
            for outer in mws[..mw_idx].iter().rev() {
                for (k, v) in &outer.post {
                    h.insert(k.to_ascii_lowercase(), v.clone());
                }
                for k in &outer.post_delete {
                    h.remove(&k.to_ascii_lowercase());
                }
            }
            let hdr = header_pool.intern(403, h);
            let uid = mw_idx * 16 + ii;
            target_guards.push(emit_ip_restriction_guard_js(ir, &hdr, uid));
        }
        for (si, branches) in mw.some_guards.iter().enumerate() {
            let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
            let uid = mw_idx * 16 + si;
            target_guards.push(emit_some_guard_js(branches, &outer_refs, header_pool, uid));
        }
        // Round 76 (v0.6.0): hono/trailing-slash alwaysRedirect pre-guard (GET/HEAD only)
        let is_get_or_head = head_aware || matches!(known_method, Some("GET" | "HEAD"));
        let is_non_get_head = matches!(known_method, Some(m) if m != "GET" && m != "HEAD");
        if !is_non_get_head {
            for ts in &mw.trailing_slashes {
                if ts.always_redirect {
                    let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
                    target_guards.push(emit_trailing_slash_guard_js(ts, &outer_refs, is_get_or_head));
                }
            }
        }
        // Round 76 (v0.6.0): hono/body-limit Zero-Context guard (sync Content-Length fast path + async stream fallback)
        if !is_get_or_head && !mw.body_limits.is_empty() {
            let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
            let bl_entries: Vec<(u64, String)> = mw
                .body_limits
                .iter()
                .map(|bl| (bl.max_size, emit_body_limit_413_hdr(&outer_refs, header_pool)))
                .collect();
            for &(max_sz, ref hdr_413) in &bl_entries {
                target_guards.push(format!(
                    "if (request.body && request.headers.has(\"content-length\") && !request.headers.has(\"transfer-encoding\") && parseInt(request.headers.get(\"content-length\") || \"0\", 10) > {max_sz}) return new Response(\"Payload Too Large\", {hdr_413});"
                ));
            }
            entered_async = true;
            for &(max_sz, ref hdr_413) in &bl_entries {
                async_guards.push(format!(
                    "if (request.body && (!request.headers.has(\"content-length\") || request.headers.has(\"transfer-encoding\"))) {{ const __bl = await __pyris_body_limit(request, {max_sz}); if (__bl === null) return new Response(\"Payload Too Large\", {hdr_413}); request = __bl; }}"
                ));
            }
        }
        // Round 81 (v0.6.6): hono/jwt Zero-Context guard (sync header/cookie extract + async WebCrypto HMAC verify)
        if !mw.jwt_auths.is_empty() {
            let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
            for (ji, jg) in mw.jwt_auths.iter().enumerate() {
                let suffix = if mw.jwt_auths.len() == 1 {
                    format!("{mw_idx}")
                } else {
                    format!("{mw_idx}_{ji}")
                };
                let (sync_js, async_js) =
                    emit_jwt_guard_parts(jg, &suffix, &outer_refs, header_pool);
                let target_sync = if entered_async {
                    &mut async_guards
                } else {
                    &mut auth_guards
                };
                target_sync.push(sync_js);
                entered_async = true;
                async_guards.push(async_js);
            }
        }
        // Round 90 (v0.7.5): hono/mount Zero-Context middleware
        if !mw.mounts.is_empty() {
            entered_async = true;
            for (mi, mt) in mw.mounts.iter().enumerate() {
                let uid = format!("{mw_idx}_{mi}");
                async_guards.push(emit_mount_guard_js(mt, mt.strip_len, &uid));
            }
        }
        // Round 87 (v0.7.2): hono/method-override Zero-Context guard
        let is_guaranteed_get_mo = known_method == Some("GET") && !head_aware;
        if !is_guaranteed_get_mo && !mw.method_overrides.is_empty() {
            let skip_get_check = known_method.is_some() && known_method != Some("GET");
            for (mi, mo) in mw.method_overrides.iter().enumerate() {
                let uid = mw_idx * 16 + mi;
                let (sync_js, async_js) = emit_method_override_guard_parts(mo, uid, skip_get_check);
                if let Some(js) = sync_js {
                    let target_sync = if entered_async {
                        &mut async_guards
                    } else {
                        &mut auth_guards
                    };
                    target_sync.push(js);
                }
                if let Some(js) = async_js {
                    entered_async = true;
                    async_guards.push(js);
                }
            }
        }
        if !mw.z_validators.is_empty() {
            entered_async = true;
        }
        for zv in &mw.z_validators {
            let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
            let schema = &zv.schema_expr;
            let unique_target = mws
                .iter()
                .flat_map(|m| {
                    m.z_validators
                        .iter()
                        .map(|z| z.target.as_str())
                        .chain(m.hono_validators.iter().map(|h| h.target.as_str()))
                })
                .filter(|t| *t == zv.target.as_str())
                .count()
                == 1;
            let schema_recv = if !schema.is_empty()
                && !schema.starts_with('.')
                && !schema.ends_with('.')
                && schema
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'.')
            {
                schema.to_string()
            } else {
                format!("({schema})")
            };
            let res_var_name = if unique_target {
                format!("__zv_res{mw_idx}")
            } else {
                "__zv_res".to_string()
            };
            let zv_400_res = InlineResponse {
                kind: InlineKind::Json,
                body_expr: format!("JSON.stringify({res_var_name})"),
                status: 400,
                status_expr: None,
                extra_headers: Vec::new(),
                dyn_headers: Vec::new(),
                preamble: Vec::new(),
                steps: Vec::new(),
                has_user_call: false,
                is_async: false,
            };
            let ret_zv_400 = emit_custom_guard_return(
                &zv_400_res,
                false,
                &outer_refs,
                "",
                head_aware,
                header_pool,
            )
            .unwrap_or_else(|| {
                let mut h_json = BTreeMap::new();
                for outer in &mws[..mw_idx] {
                    for (k, v) in &outer.pre {
                        h_json.insert(k.to_ascii_lowercase(), v.clone());
                    }
                }
                h_json
                    .entry("content-type".to_string())
                    .or_insert_with(|| "application/json; charset=UTF-8".to_string());
                for outer in mws[..mw_idx].iter().rev() {
                    for (k, v) in &outer.post {
                        h_json.insert(k.to_ascii_lowercase(), v.clone());
                    }
                    for k in &outer.post_delete {
                        h_json.remove(&k.to_ascii_lowercase());
                    }
                }
                let json_hdr = header_pool.intern(400, h_json);
                format!("return new Response(JSON.stringify({res_var_name}), {json_hdr});")
            });
            let emit_zv_simple = |target_name: &str, input_expr: String| -> String {
                if unique_target {
                    format!(
                        "const {res_var_name} = await {schema_recv}.safeParseAsync({input_expr}); if (!{res_var_name}.success) {{ {ret_zv_400} }} const __pyris_valid_{target_name} = {res_var_name}.data;"
                    )
                } else {
                    format!(
                        "let __pyris_valid_{target_name}; {{ const {res_var_name} = await {schema_recv}.safeParseAsync({input_expr}); if (!{res_var_name}.success) {{ {ret_zv_400} }} __pyris_valid_{target_name} = {res_var_name}.data; }}"
                    )
                }
            };
            match zv.target.as_str() {
                "json" => {
                    let bad_json_res = InlineResponse {
                        kind: InlineKind::Body,
                        body_expr: "\"Malformed JSON in request body\"".to_string(),
                        status: 400,
                        status_expr: None,
                        extra_headers: Vec::new(),
                        dyn_headers: Vec::new(),
                        preamble: Vec::new(),
                        steps: Vec::new(),
                        has_user_call: false,
                        is_async: false,
                    };
                    let ret_bad_json = emit_custom_guard_return(
                        &bad_json_res,
                        true,
                        &outer_refs,
                        "",
                        head_aware,
                        header_pool,
                    )
                    .unwrap_or_else(|| {
                        let mut h_bad = BTreeMap::new();
                        for outer in &mws[..mw_idx] {
                            for (k, v) in &outer.pre {
                                h_bad.insert(k.to_ascii_lowercase(), v.clone());
                            }
                        }
                        for outer in mws[..mw_idx].iter().rev() {
                            for (k, v) in &outer.post {
                                h_bad.insert(k.to_ascii_lowercase(), v.clone());
                            }
                            for k in &outer.post_delete {
                                h_bad.remove(&k.to_ascii_lowercase());
                            }
                        }
                        let bad_hdr = header_pool.intern(400, h_bad);
                        format!("return new Response(\"Malformed JSON in request body\", {bad_hdr});")
                    });
                    if unique_target {
                        async_guards.push(format!(
                            "const __ct{mw_idx} = request.headers.get(\"content-type\"); let __zv_in{mw_idx}; if (!__ct{mw_idx} || !__JSON_CT_RE.test(__ct{mw_idx})) {{ __zv_in{mw_idx} = {{}}; }} else {{ try {{ __zv_in{mw_idx} = await request.json(); }} catch {{ {ret_bad_json} }} }} const {res_var_name} = await {schema_recv}.safeParseAsync(__zv_in{mw_idx}); if (!{res_var_name}.success) {{ {ret_zv_400} }} const __pyris_valid_json = {res_var_name}.data;"
                        ));
                    } else {
                        async_guards.push(format!(
                            "let __pyris_valid_json; {{ const __ct = request.headers.get(\"content-type\"); let __zv_in; if (!__ct || !__JSON_CT_RE.test(__ct)) {{ __zv_in = {{}}; }} else {{ try {{ __zv_in = await request.json(); }} catch {{ {ret_bad_json} }} }} const {res_var_name} = await {schema_recv}.safeParseAsync(__zv_in); if (!{res_var_name}.success) {{ {ret_zv_400} }} __pyris_valid_json = {res_var_name}.data; }}"
                        ));
                    }
                }
                "query" => {
                    async_guards.push(emit_zv_simple(
                        "query",
                        "__pyris_query_obj(__url, __queryStart)".to_string(),
                    ));
                }
                "param" => {
                    let mut seen = HashSet::<&str>::new();
                    let mut fields: Vec<String> = Vec::new();
                    for p in params.iter().rev() {
                        if seen.insert(p.name.as_str()) {
                            let val = emit_fast_decode(&p.expr, p.safe_raw);
                            fields.push(format!("{:?}: {val}", p.name));
                        }
                    }
                    fields.reverse();
                    let param_obj = format!("{{ {} }}", fields.join(", "));
                    async_guards.push(emit_zv_simple("param", param_obj));
                }
                "header" => {
                    if let Some(inline_obj) = try_extract_static_zod_header_obj(schema) {
                        async_guards.push(emit_zv_simple("header", inline_obj));
                    } else if zv.header_all_lowercase {
                        async_guards.push(emit_zv_simple(
                            "header",
                            "Object.fromEntries(request.headers)".to_string(),
                        ));
                    } else {
                        async_guards.push(emit_zv_simple(
                            "header",
                            format!("__pyris_zval_hdr(request, {schema})"),
                        ));
                    }
                }
                "cookie" => {
                    async_guards.push(emit_zv_simple(
                        "cookie",
                        "__pyris_cookies_obj(request)".to_string(),
                    ));
                }
                _ => return false,
            }
        }
        // Round 28 + 51: Official `hono/validator` Zero-Context AOT fusion
        for hv in &mw.hono_validators {
            if hv.target == "json" || hv.is_async {
                entered_async = true;
            }
            let target_guards = if entered_async {
                &mut async_guards
            } else {
                &mut auth_guards
            };
            let target_count: usize = mws
                .iter()
                .map(|m| {
                    m.z_validators.iter().filter(|z| z.target == hv.target).count()
                        + m.hono_validators
                            .iter()
                            .filter(|h| h.target == hv.target)
                            .count()
                })
                .sum();
            let unique_hv_target = target_count == 1;
            let hv_prefix = format!("__pyris_hv{mw_idx}_");
            let mut inner_stmts: Vec<String> = Vec::new();
            let val_var = hv
                .value_ident
                .as_ref()
                .map(|vi| vi.replace("__PYRIS_MW_", &hv_prefix));
            match hv.target.as_str() {
                "json" => {
                    let mut h_bad = BTreeMap::new();
                    for outer in &mws[..mw_idx] {
                        for (k, v) in &outer.pre {
                            h_bad.insert(k.to_ascii_lowercase(), v.clone());
                        }
                    }
                    for outer in mws[..mw_idx].iter().rev() {
                        for (k, v) in &outer.post {
                            h_bad.insert(k.to_ascii_lowercase(), v.clone());
                        }
                        for k in &outer.post_delete {
                            h_bad.remove(&k.to_ascii_lowercase());
                        }
                    }
                    let bad_hdr = header_pool.intern(400, h_bad);
                    if let Some(vn) = &val_var {
                        inner_stmts.push(format!("let {vn};"));
                        if unique_hv_target {
                            inner_stmts.push(format!(
                                "const __ct{mw_idx} = request.headers.get(\"content-type\"); if (!__ct{mw_idx} || !__JSON_CT_RE.test(__ct{mw_idx})) {{ {vn} = {{}}; }} else {{ try {{ {vn} = await request.json(); }} catch {{ return new Response(\"Malformed JSON in request body\", {bad_hdr}); }} }}"
                            ));
                        } else {
                            inner_stmts.push(format!(
                                "{{ const __ct = request.headers.get(\"content-type\"); if (!__ct || !__JSON_CT_RE.test(__ct)) {{ {vn} = {{}}; }} else {{ try {{ {vn} = await request.json(); }} catch {{ return new Response(\"Malformed JSON in request body\", {bad_hdr}); }} }} }}"
                            ));
                        }
                    } else if unique_hv_target {
                        inner_stmts.push(format!(
                            "const __ct{mw_idx} = request.headers.get(\"content-type\"); if (__ct{mw_idx} && __JSON_CT_RE.test(__ct{mw_idx})) {{ try {{ await request.json(); }} catch {{ return new Response(\"Malformed JSON in request body\", {bad_hdr}); }} }}"
                        ));
                    } else {
                        inner_stmts.push(format!(
                            "{{ const __ct = request.headers.get(\"content-type\"); if (__ct && __JSON_CT_RE.test(__ct)) {{ try {{ await request.json(); }} catch {{ return new Response(\"Malformed JSON in request body\", {bad_hdr}); }} }} }}"
                        ));
                    }
                }
                "query" | "param" | "header" | "cookie" => {}
                _ => return false,
            }

            let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
            for step in &hv.steps {
                match step {
                    CustomMwStep::LocalConst { ident, expr } => {
                        let local_id = ident.replace("__PYRIS_MW_", &hv_prefix);
                        let local_expr = expr.replace("__PYRIS_MW_", &hv_prefix);
                        inner_stmts.push(format!("const {local_id} = {local_expr};"));
                    }
                    CustomMwStep::Stmt(stmt) => {
                        inner_stmts.push(stmt.replace("__PYRIS_MW_", &hv_prefix));
                    }
                    CustomMwStep::Guard { cond, res, is_throw } => {
                        let cond_js = cond.replace("__PYRIS_MW_", &hv_prefix);
                        let Some(ret_stmt) = emit_custom_guard_return(
                            res,
                            *is_throw,
                            &outer_refs,
                            &hv_prefix,
                            head_aware,
                            header_pool,
                        ) else {
                            return false;
                        };
                        inner_stmts.push(format!("if ({cond_js}) {ret_stmt}"));
                    }
                    CustomMwStep::SetVar { .. } => return false,
                }
            }

            let target_name = &hv.target;
            let ret_raw = hv.return_expr.replace("__PYRIS_MW_", &hv_prefix);
            let ret_js = {
                let t = ret_raw.trim();
                let mut can_strip = t.starts_with("({") && t.ends_with("})");
                if can_strip {
                    let bytes = t.as_bytes();
                    let mut depth = 0i32;
                    let mut quote: Option<u8> = None;
                    let mut esc = false;
                    for (idx, &b) in bytes.iter().enumerate() {
                        if let Some(q) = quote {
                            if esc {
                                esc = false;
                            } else if b == b'\\' {
                                esc = true;
                            } else if b == q {
                                quote = None;
                            }
                            continue;
                        }
                        match b {
                            b'"' | b'\'' | b'`' => quote = Some(b),
                            b'(' => depth += 1,
                            b')' => {
                                depth -= 1;
                                if depth == 0 && idx + 1 < bytes.len() {
                                    can_strip = false;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    if depth != 0 {
                        can_strip = false;
                    }
                }
                if can_strip {
                    t[1..t.len() - 1].to_string()
                } else {
                    ret_raw
                }
            };
            let valid_decl = if unique_hv_target {
                format!("const __pyris_valid_{target_name}")
            } else {
                format!("__pyris_valid_{target_name}")
            };
            if hv.may_return_response {
                let hv_r = if unique_hv_target {
                    format!("__hv_r{mw_idx}")
                } else {
                    "__hv_r".to_string()
                };
                let hvh = if unique_hv_target {
                    format!("__hvh{mw_idx}")
                } else {
                    "__hvh".to_string()
                };
                let mut post_ops = Vec::new();
                for outer in &mws[..mw_idx] {
                    for (k, v) in &outer.pre {
                        post_ops.push(format!("{hvh}.set({:?}, {:?});", k.to_ascii_lowercase(), v));
                    }
                }
                for outer in mws[..mw_idx].iter().rev() {
                    for (k, v) in &outer.post {
                        post_ops.push(format!("{hvh}.set({:?}, {:?});", k.to_ascii_lowercase(), v));
                    }
                    for k in &outer.post_delete {
                        post_ops.push(format!("{hvh}.delete({:?});", k.to_ascii_lowercase()));
                    }
                }
                if post_ops.is_empty() {
                    inner_stmts.push(format!(
                        "const {hv_r} = {ret_js}; if ({hv_r} instanceof Response) return {hv_r}; {valid_decl} = {hv_r};"
                    ));
                } else {
                    inner_stmts.push(format!(
                        "const {hv_r} = {ret_js}; if ({hv_r} instanceof Response) {{ const {hvh} = new Headers({hv_r}.headers); {} return new Response({hv_r}.body, {{ status: {hv_r}.status, headers: {hvh} }}); }} {valid_decl} = {hv_r};",
                        post_ops.join(" ")
                    ));
                }
            } else {
                inner_stmts.push(format!("{valid_decl} = {ret_js};"));
            }

            if matches!(hv.target.as_str(), "query" | "header" | "cookie" | "param") {
                if let Some(vn) = &val_var {
                    let param_map = if hv.target == "param" {
                        let mut map = HashMap::<String, (String, bool)>::new();
                        for p in params {
                            map.insert(p.name.clone(), (p.expr.clone(), p.safe_raw));
                        }
                        Some(map)
                    } else {
                        None
                    };
                    if let Some((prelude_stmts, rewritten_inner)) =
                        try_rewrite_validator_static_access(
                            &inner_stmts,
                            vn,
                            hv.target.as_str(),
                            &hv_prefix,
                            param_map.as_ref(),
                        )
                    {
                        let mut final_stmts = prelude_stmts;
                        final_stmts.push(rewritten_inner);
                        if unique_hv_target {
                            target_guards.push(final_stmts.join(" "));
                        } else {
                            target_guards.push(format!(
                                "let __pyris_valid_{target_name}; {{ {} }}",
                                final_stmts.join(" ")
                            ));
                        }
                        continue;
                    }
                    let decl = if hv.target == "query" {
                        format!("const {vn} = __pyris_query_obj(__url, __queryStart);")
                    } else if hv.target == "header" {
                        format!("const {vn} = Object.fromEntries(request.headers);")
                    } else if hv.target == "cookie" {
                        format!("const {vn} = __pyris_cookies_obj(request);")
                    } else {
                        let mut seen = HashSet::<&str>::new();
                        let mut fields: Vec<String> = Vec::new();
                        for p in params.iter().rev() {
                            if seen.insert(p.name.as_str()) {
                                let val = emit_fast_decode(&p.expr, p.safe_raw);
                                fields.push(format!("{:?}: {val}", p.name));
                            }
                        }
                        fields.reverse();
                        format!("const {vn} = {{ {} }};", fields.join(", "))
                    };
                    inner_stmts.insert(0, decl);
                }
            }

            if unique_hv_target {
                target_guards.push(inner_stmts.join(" "));
            } else {
                target_guards.push(format!(
                    "let __pyris_valid_{target_name}; {{ {} }}",
                    inner_stmts.join(" ")
                ));
            }
        }
        if !mw.custom_post_steps.is_empty() {
            let needs_pn = entered_async || !custom_post_splits.is_empty()
                || logger_info.is_some()
                || timing_info.is_some()
                || etag_info.is_some()
                || compress_info.is_some()
                || cache_info.is_some()
                || pretty_json_info.is_some();
            if needs_pn {
                hoisted_let_decls.push(format!("let __pyris_pn{mw_idx} = false;"));
                let target_pn = if entered_async {
                    &mut async_guards
                } else {
                    &mut auth_guards
                };
                target_pn.push(format!("__pyris_pn{mw_idx} = true;"));
            }
            custom_post_splits.push((mw_idx, auth_guards.len(), needs_pn));
        }
    }

    let mut step_stmts = Vec::with_capacity(inlined.steps.len());
    for step in &inlined.steps {
        match step {
            InlinedStep::Stmt(s) => step_stmts.push(s.clone()),
            InlinedStep::EarlyReturn(er) => {
                let Some(er_ret) = build_inlined_return_stmt(
                    &er.res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                ) else {
                    return false;
                };
                if er.stmts.is_empty() {
                    step_stmts.push(format!("if ({}) {er_ret}", er.cond));
                } else {
                    step_stmts.push(format!(
                        "if ({}) {{ {} {er_ret} }}",
                        er.cond,
                        er.stmts.join(" ")
                    ));
                }
            }
            InlinedStep::TryReturn {
                stmts,
                res,
                catch_var,
            } => {
                let Some(try_ret) = build_inlined_return_stmt(
                    res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                ) else {
                    return false;
                };
                let body = if stmts.is_empty() {
                    try_ret
                } else {
                    format!("{} {try_ret}", stmts.join(" "))
                };
                if let Some(cv) = catch_var {
                    step_stmts.push(format!(
                        "let {cv}; try {{ {body} }} catch (__pyris_e) {{ {cv} = __pyris_e; }}"
                    ));
                } else {
                    step_stmts.push(format!("try {{ {body} }} catch {{}}"));
                }
            }
            InlinedStep::TryCatchReturn {
                stmts,
                catch_var,
                catch_stmts,
                res,
            } => {
                let Some(catch_ret) = build_inlined_return_stmt(
                    res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                ) else {
                    return false;
                };
                let try_body = stmts.join(" ");
                let catch_body = if catch_stmts.is_empty() {
                    catch_ret
                } else {
                    format!("{} {catch_ret}", catch_stmts.join(" "))
                };
                if let Some(cv) = catch_var {
                    step_stmts.push(format!(
                        "try {{ {try_body} }} catch ({cv}) {{ {catch_body} }}"
                    ));
                } else {
                    step_stmts.push(format!("try {{ {try_body} }} catch {{ {catch_body} }}"));
                }
            }
        }
    }

    let mut flattened_inlined = None;
    let mut flattened_stmts: Option<String> = None;
    if inlined.is_async
        && async_guards.is_empty()
        && step_stmts.is_empty()
        && inlined.preamble.is_empty()
    {
        if let Some(inner_body) = inlined
            .body_expr
            .strip_prefix("(await (async () => { ")
            .and_then(|s| s.strip_suffix("; })())"))
        {
            if let Some((stmts_part, ret_expr)) = inner_body.rsplit_once(" return ") {
                if !stmts_part.contains("return") {
                    let mut cloned = inlined.clone();
                    cloned.body_expr = ret_expr.to_string();
                    flattened_inlined = Some(cloned);
                    if !stmts_part.trim().is_empty() {
                        flattened_stmts = Some(stmts_part.trim().to_string());
                    }
                }
            }
        }
    } else if !inlined.is_async
        && auth_guards.is_empty()
        && step_stmts.is_empty()
        && inlined.preamble.is_empty()
    {
        if let Some(inner_body) = inlined
            .body_expr
            .strip_prefix("(() => { ")
            .and_then(|s| s.strip_suffix("; })()"))
        {
            if let Some((stmts_part, ret_expr)) = inner_body.rsplit_once(" return ") {
                if !stmts_part.contains("return") {
                    let mut cloned = inlined.clone();
                    cloned.body_expr = ret_expr.to_string();
                    flattened_inlined = Some(cloned);
                    if !stmts_part.trim().is_empty() {
                        flattened_stmts = Some(stmts_part.trim().to_string());
                    }
                }
            }
        }
    }
    let effective_inlined = flattened_inlined.as_ref().unwrap_or(inlined);

    // Round 79 (v0.6.4): `hono/etag` is a 0-overhead no-op on non-GET/HEAD/QUERY routes
    // and on non-2xx responses (such as 404 Not Found or 301/302 redirects) with no 2xx early returns.
    if let Some(km) = known_method {
        if !matches!(km, "GET" | "HEAD" | "QUERY") {
            etag_info = None;
        }
        if matches!(km, "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS" | "HEAD") {
            cache_info = None;
        } else if cache_info.is_some() && km != "GET" {
            return false;
        }
    } else if cache_info.is_some() {
        return false;
    }
    if let Some((ca_idx, _, _)) = cache_info {
        let has_unsafe_outer = mws[..ca_idx].iter().any(|outer| {
            !outer.pre.is_empty()
                || !outer.post.is_empty()
                || !outer.post_delete.is_empty()
                || outer.cors.is_some()
                || !outer.request_ids.is_empty()
                || outer.language_detectors.iter().any(|ld| ld.cache_cookie.is_some())
        });
        if has_unsafe_outer {
            return false;
        }
    }
    if etag_info.is_some()
        && !(200..=299).contains(&effective_inlined.status)
        && !matches!(
            effective_inlined.kind,
            InlineKind::RawResponse | InlineKind::Throw
        )
        && !inlined.steps.iter().any(|s| {
            matches!(s, InlinedStep::EarlyReturn(er) if (200..=299).contains(&er.res.status))
                || matches!(s, InlinedStep::TryReturn { res, .. } | InlinedStep::TryCatchReturn { res, .. } if (200..=299).contains(&res.status))
        })
    {
        etag_info = None;
    }

    // Round 79 (v0.6.4): Compile-time static SHA-1 ETag fast path — eliminates runtime
    // `crypto.subtle.digest`, `Response.clone()`, and async overhead on static GET/HEAD routes!
    const DEFAULT_ETAG_RETAINED: &[&str] = &[
        "cache-control",
        "content-location",
        "date",
        "etag",
        "expires",
        "vary",
    ];
    if let Some((et_idx, et_split, et)) = etag_info {
        if !inlined.is_async
            && logger_info.is_none()
            && timing_info.is_none()
            && compress_info.is_none()
            && pretty_json_info.is_none()
            && cache_info.is_none()
            && matches!(
                effective_inlined.kind,
                InlineKind::Text | InlineKind::Json | InlineKind::Html | InlineKind::Body
            )
            && (200..=299).contains(&effective_inlined.status)
            && effective_inlined.status_expr.is_none()
            && step_stmts.is_empty()
            && inlined.preamble.is_empty()
            && effective_inlined.dyn_headers.is_empty()
            && flattened_stmts.is_none()
            && auth_guards.len() == et_split
            && mws.iter().all(|m| {
                m.cors.is_none()
                    && m.request_ids.is_empty()
                    && m.custom_post_steps.is_empty()
                    && m.language_detectors.iter().all(|ld| ld.cache_cookie.is_none())
            })
            && (head_aware || matches!(known_method, Some("GET" | "HEAD" | "QUERY")))
        {
            let mut seen_extra = HashSet::with_capacity(effective_inlined.extra_headers.len());
            let has_dup_extra = effective_inlined
                .extra_headers
                .iter()
                .any(|(k, _)| !seen_extra.insert(k.to_ascii_lowercase()));
            if !has_dup_extra {
                if let Some(body_str) =
                    super::json_aot::extract_js_string_literal(&effective_inlined.body_expr)
                {
                    if !body_str.is_empty() && body_str.len() < 262_144 {
                        let mut inner_headers = BTreeMap::new();
                        for mw in mws {
                            for (k, v) in &mw.pre {
                                inner_headers.insert(k.to_ascii_lowercase(), v.clone());
                            }
                        }
                        match &effective_inlined.kind {
                            InlineKind::Json => {
                                inner_headers
                                    .entry("content-type".to_string())
                                    .or_insert_with(|| {
                                        "application/json; charset=UTF-8".to_string()
                                    });
                            }
                            InlineKind::Html => {
                                inner_headers
                                    .entry("content-type".to_string())
                                    .or_insert_with(|| "text/html; charset=UTF-8".to_string());
                            }
                            InlineKind::Text => {
                                inner_headers
                                    .entry("content-type".to_string())
                                    .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
                            }
                            _ => {}
                        }
                        for (k, v) in &effective_inlined.extra_headers {
                            inner_headers.insert(k.to_ascii_lowercase(), v.clone());
                        }
                        for mw in mws[et_idx + 1..].iter().rev() {
                            for (k, v) in &mw.post {
                                inner_headers.insert(k.to_ascii_lowercase(), v.clone());
                            }
                            for k in &mw.post_delete {
                                inner_headers.remove(&k.to_ascii_lowercase());
                            }
                        }
                        if !inner_headers.contains_key("etag") {
                            let hex = sha1_hex(body_str.as_bytes());
                            let strong_tag = format!("\"{hex}\"");
                            let etag_val = if et.weak {
                                format!("W/\"{hex}\"")
                            } else {
                                strong_tag.clone()
                            };
                            let mut h200 = inner_headers.clone();
                            h200.insert("etag".to_string(), etag_val.clone());
                            for mw in mws[..et_idx].iter().rev() {
                                for (k, v) in &mw.post {
                                    h200.insert(k.to_ascii_lowercase(), v.clone());
                                }
                                for k in &mw.post_delete {
                                    h200.remove(&k.to_ascii_lowercase());
                                }
                            }
                            let hdr_200 = header_pool.intern(effective_inlined.status, h200);

                            let mut h304 = BTreeMap::new();
                            for (k, v) in &inner_headers {
                                let keep = match &et.retained_headers {
                                    Some(list) => list.iter().any(|r| r == k),
                                    None => DEFAULT_ETAG_RETAINED.contains(&k.as_str()),
                                };
                                if keep {
                                    h304.insert(k.clone(), v.clone());
                                }
                            }
                            h304.insert("etag".to_string(), etag_val.clone());
                            for mw in mws[..et_idx].iter().rev() {
                                for (k, v) in &mw.post {
                                    h304.insert(k.to_ascii_lowercase(), v.clone());
                                }
                                for k in &mw.post_delete {
                                    h304.remove(&k.to_ascii_lowercase());
                                }
                            }
                            let hdr_304 = header_pool.intern(304, h304);

                            let etag_val_js = format!("{etag_val:?}");
                            let strong_tag_js = format!("{strong_tag:?}");
                            let resp_200 = if head_aware {
                                format!(
                                    "method === \"HEAD\" ? new Response(null, {hdr_200}) : new Response({}, {hdr_200})",
                                    effective_inlined.body_expr
                                )
                            } else {
                                format!(
                                    "new Response({}, {hdr_200})",
                                    effective_inlined.body_expr
                                )
                            };
                            let mut parts = auth_guards;
                            parts.push(
                                "const __inm = request.headers.get(\"if-none-match\");".to_string(),
                            );
                            parts.push(format!(
                                "if (__inm !== null && (__inm === {etag_val_js} || __inm === \"*\" || __pyris_etag_match(__inm, {strong_tag_js}))) return new Response(null, {hdr_304});"
                            ));
                            parts.push(format!("return {resp_200};"));
                            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
                            return true;
                        }
                    }
                }
            }
        }
        // Dynamic/async `etag`: bail if outer middlewares have non-retained post headers, cors,
        // or requestId that would otherwise be stripped on 304.
        let has_unsafe_outer = mws[..et_idx].iter().any(|outer| {
            outer.cors.is_some()
                || !outer.request_ids.is_empty()
                || !outer.custom_post_steps.is_empty()
                || outer.language_detectors.iter().any(|ld| ld.cache_cookie.is_some())
                || outer.post.iter().any(|(k, _)| {
                    let low = k.to_ascii_lowercase();
                    match &et.retained_headers {
                        Some(list) => !list.iter().any(|r| r == &low),
                        None => !DEFAULT_ETAG_RETAINED.contains(&low.as_str()),
                    }
                })
        });
        if has_unsafe_outer {
            return false;
        }
    }

    let eff_head_aware = if etag_info.is_some() || compress_info.is_some() {
        false
    } else {
        head_aware
    };
    let Some(ret_stmt) = build_inlined_return_stmt(
        effective_inlined,
        mws,
        eff_head_aware,
        header_pool,
        inlined_on_error,
    ) else {
        return false;
    };

    let etag_call_args = etag_info.map(|(_, _, et)| {
        let weak_s = if et.weak { "true" } else { "false" };
        let ret_s = match &et.retained_headers {
            Some(list) => format!(
                "[{}]",
                list.iter()
                    .map(|s| format!("{s:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            None => "null".to_string(),
        };
        (weak_s, ret_s)
    });
    let compress_call_args = compress_info.map(|(_, _, cp)| {
        let enc_s = match &cp.encoding {
            Some(e) => format!("{e:?}"),
            None => "null".to_string(),
        };
        (enc_s, cp.threshold)
    });

    let uses_metrics = timing_info.is_some() && inlined_uses_timing_metrics(inlined);
    let (tm_setup, tm_finish) = timing_info
        .map(|(_, _, tm)| emit_timing_setup_and_finish(tm, uses_metrics, "__tr"))
        .unwrap_or((None, None));

    let active_post_count = usize::from(logger_info.is_some())
        + usize::from(timing_info.is_some())
        + usize::from(etag_info.is_some())
        + usize::from(compress_info.is_some())
        + usize::from(cache_info.is_some())
        + usize::from(pretty_json_info.is_some());
    let has_custom_post = !custom_post_splits.is_empty();
    let any_custom_post_async = mws.iter().any(|m| m.custom_post_is_async);
    let multi_post_async = (active_post_count >= 2
        && !(active_post_count == 2 && logger_info.is_some() && timing_info.is_some()))
        || (has_custom_post && (any_custom_post_async || active_post_count >= 1));

    if inlined.is_async || !async_guards.is_empty() || multi_post_async {
        let mut pre_guards = auth_guards;
        let mut post_guards = Vec::new();
        if let Some(split_idx) = [
            logger_info.map(|(_, s, _)| s),
            timing_info.map(|(_, s, _)| s),
            etag_info.map(|(_, s, _)| s),
            compress_info.map(|(_, s, _)| s),
            cache_info.map(|(_, s, _)| s),
            pretty_json_info.map(|(_, s, _)| s),
            custom_post_splits.first().map(|(_, s, _)| *s),
        ]
        .into_iter()
        .flatten()
        .min()
        {
            post_guards = pre_guards.split_off(split_idx);
        }
        let mut inner = Vec::new();
        inner.extend(post_guards);
        inner.extend(async_guards);
        inner.extend(step_stmts);
        inner.extend(inlined.preamble.iter().cloned());
        if let Some(fs) = flattened_stmts {
            inner.push(fs);
        }
        inner.push(ret_stmt);
        let mut promise_expr = format!(
            "(async () => {{ try {{ {} }} catch (err) {{ {async_catch} }} }})()",
            inner.join(" ")
        );

        enum AsyncWrap {
            Timeout(u64, String),
            Timing(String),
            Logger(String),
            Etag(&'static str, String),
            Compress(String, u64),
            Cache(&'static str, String),
            PrettyJson(u64, String, bool),
            CustomPost {
                body_js: String,
                is_async: bool,
                has_user_call: bool,
            },
        }
        let mut wraps: Vec<(usize, AsyncWrap)> = Vec::new();
        let mut pre_stmts: Vec<(usize, String)> = Vec::new();
        for &(cp_mw_idx, _, needs_pn) in &custom_post_splits {
            let mw = &mws[cp_mw_idx];
            let mw_prefix = format!("__pyris_m{cp_mw_idx}_");
            let mut body_js =
                emit_custom_post_steps_js(&mw.custom_post_steps, &mw_prefix, "__cpr");
            // Re-apply any outer static post/post_delete headers so outer onion layers win
            for outer in mws[..cp_mw_idx].iter().rev() {
                for (k, v) in &outer.post {
                    let low = k.to_ascii_lowercase();
                    body_js.push_str(&format!(
                        " __cpr = __pyris_res_hdr(__cpr, {low:?}, {v:?}, false);"
                    ));
                }
                for k in &outer.post_delete {
                    let low = k.to_ascii_lowercase();
                    body_js.push_str(&format!(
                        " __cpr = __pyris_res_hdr(__cpr, {low:?}, void 0, false);"
                    ));
                }
            }
            let guarded_body = if needs_pn {
                format!("if (!__pyris_pn{cp_mw_idx}) return __cpr; {body_js} return __cpr;")
            } else {
                format!("{body_js} return __cpr;")
            };
            wraps.push((
                cp_mw_idx,
                AsyncWrap::CustomPost {
                    body_js: guarded_body,
                    is_async: mw.custom_post_is_async,
                    has_user_call: mw.custom_post_has_user_call,
                },
            ));
        }
        if let Some((to_idx, to_ms)) = min_timeout {
            let outer_refs: Vec<&StaticHeaderMw> = mws[..to_idx].iter().collect();
            let hdr_504 = emit_timeout_504_hdr(&outer_refs, header_pool);
            wraps.push((to_idx, AsyncWrap::Timeout(to_ms, hdr_504)));
        }
        if let Some((tm_idx, _, _)) = timing_info {
            if let Some(setup) = tm_setup {
                pre_stmts.push((tm_idx, setup));
            }
            if let Some(finish) = tm_finish {
                wraps.push((tm_idx, AsyncWrap::Timing(finish)));
            }
        }
        if let Some((lg_idx, _, lg)) = logger_info {
            let (pre_stmt, lf_ref) = emit_logger_pre_stmt(lg);
            pre_stmts.push((lg_idx, pre_stmt));
            wraps.push((lg_idx, AsyncWrap::Logger(lf_ref)));
        }
        if let (Some((et_idx, _, _)), Some((weak_s, ret_s))) = (etag_info, etag_call_args) {
            wraps.push((et_idx, AsyncWrap::Etag(weak_s, ret_s)));
        }
        if let (Some((cp_idx, _, _)), Some((enc_s, thr))) = (compress_info, compress_call_args) {
            wraps.push((cp_idx, AsyncWrap::Compress(enc_s, thr)));
        }
        if let Some((ca_idx, _, ca)) = cache_info {
            let (fn_name, ca_args) = format_cache_call_args(ca);
            wraps.push((ca_idx, AsyncWrap::Cache(fn_name, ca_args)));
        }
        if let Some((pj_idx, _, pj)) = pretty_json_info {
            wraps.push((pj_idx, AsyncWrap::PrettyJson(pj.space, pj.query.clone(), pj.force)));
        }
        pre_stmts.sort_by_key(|(idx, _)| *idx);
        wraps.sort_by(|(a, _), (b, _)| b.cmp(a));
        for (_, w) in wraps {
            match w {
                AsyncWrap::Timeout(ms, hdr_504) => {
                    promise_expr = format!("__pyris_timeout({promise_expr}, {ms}, {hdr_504})");
                }
                AsyncWrap::Timing(finish) => {
                    promise_expr = format!("{promise_expr}.then((__tr) => {finish})");
                }
                AsyncWrap::Logger(lf_ref) => {
                    promise_expr = format!(
                        "{promise_expr}.then((__lr) => (__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env), __lr))"
                    );
                }
                AsyncWrap::Etag(weak_s, ret_s) => {
                    promise_expr = format!(
                        "{promise_expr}.then((__er) => __pyris_etag(__er, request, {weak_s}, {ret_s}))"
                    );
                }
                AsyncWrap::Compress(enc_s, thr) => {
                    promise_expr = format!(
                        "{promise_expr}.then((__cr) => __pyris_compress(__cr, request, {enc_s}, {thr}))"
                    );
                }
                AsyncWrap::Cache(fn_name, ca_args) => {
                    promise_expr = format!(
                        "{fn_name}(request, executionCtx, {ca_args}, () => {promise_expr})"
                    );
                }
                AsyncWrap::PrettyJson(space, query, force) => {
                    if force {
                        promise_expr = format!(
                            "{promise_expr}.then((__pr) => __pyris_pretty_json(__pr, {space}))"
                        );
                    } else {
                        promise_expr = format!(
                            "{promise_expr}.then((__pr) => (__queryStart > 0 && __pyris_query(__url, __queryStart, {query:?}) !== undefined ? __pyris_pretty_json(__pr, {space}) : __pr))"
                        );
                    }
                }
                AsyncWrap::CustomPost {
                    body_js,
                    is_async,
                    has_user_call,
                } => {
                    let async_kw = if is_async { "async " } else { "" };
                    let inner_body = if has_user_call && !async_catch.is_empty() {
                        format!("try {{ {body_js} }} catch (err) {{ {async_catch} }}")
                    } else {
                        body_js
                    };
                    promise_expr = format!("{promise_expr}.then({async_kw}(__cpr) => {{ {inner_body} }})");
                }
            }
        }
        let async_ret = format!("return {promise_expr};");
        if hoisted_let_decls.is_empty() && pre_guards.is_empty() && pre_stmts.is_empty() {
            out.push_str(&format!("{indent}{async_ret}\n"));
        } else {
            let mut parts = hoisted_let_decls;
            parts.extend(pre_guards);
            for (_, ps) in pre_stmts {
                parts.push(ps);
            }
            parts.push(async_ret);
            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
        }
    } else if has_custom_post {
        let split_idx = custom_post_splits[0].1;
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(split_idx);
        let has_early_ret = !post_guards.is_empty()
            || inlined.steps.iter().any(|s| {
                matches!(
                    s,
                    InlinedStep::EarlyReturn(_)
                        | InlinedStep::TryReturn { .. }
                        | InlinedStep::TryCatchReturn { .. }
                )
            });
        let mut parts = hoisted_let_decls;
        parts.extend(pre_guards);
        if !has_early_ret {
            parts.extend(step_stmts);
            parts.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                parts.push(fs);
            }
            if let Some(expr) = ret_stmt
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
            {
                parts.push(format!("let __cpr = {expr};"));
            } else {
                parts.push(format!("let __cpr = (() => {{ {ret_stmt} }})();"));
            }
        } else {
            let mut inner = Vec::new();
            inner.extend(post_guards);
            inner.extend(step_stmts);
            inner.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                inner.push(fs);
            }
            inner.push(ret_stmt);
            parts.push(format!(
                "let __cpr = (() => {{ {} }})();",
                inner.join(" ")
            ));
        }
        for &(cp_mw_idx, _, needs_pn) in custom_post_splits.iter().rev() {
            let mw = &mws[cp_mw_idx];
            let mw_prefix = format!("__pyris_m{cp_mw_idx}_");
            let mut body_js =
                emit_custom_post_steps_js(&mw.custom_post_steps, &mw_prefix, "__cpr");
            for outer in mws[..cp_mw_idx].iter().rev() {
                for (k, v) in &outer.post {
                    let low = k.to_ascii_lowercase();
                    body_js.push_str(&format!(
                        " __cpr = __pyris_res_hdr(__cpr, {low:?}, {v:?}, false);"
                    ));
                }
                for k in &outer.post_delete {
                    let low = k.to_ascii_lowercase();
                    body_js.push_str(&format!(
                        " __cpr = __pyris_res_hdr(__cpr, {low:?}, void 0, false);"
                    ));
                }
            }
            if needs_pn {
                parts.push(format!("if (__pyris_pn{cp_mw_idx}) {{ {body_js} }}"));
            } else {
                parts.push(body_js);
            }
        }
        parts.push("return __cpr;".to_string());
        out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
    } else if let Some((_, ca_split, ca)) = cache_info {
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(ca_split);
        let (fn_name, ca_args) = format_cache_call_args(ca);
        let mut inner = Vec::new();
        inner.extend(post_guards);
        inner.extend(step_stmts);
        inner.extend(inlined.preamble.iter().cloned());
        if let Some(fs) = flattened_stmts {
            inner.push(fs);
        }
        let next_fn = if inner.is_empty() {
            if let Some(expr) = ret_stmt
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
            {
                format!("() => {expr}")
            } else {
                format!("() => {{ {ret_stmt} }}")
            }
        } else {
            inner.push(ret_stmt);
            format!("() => {{ {} }}", inner.join(" "))
        };
        let mut parts = pre_guards;
        parts.push(format!(
            "return {fn_name}(request, executionCtx, {ca_args}, {next_fn});"
        ));
        if parts.len() == 1 {
            out.push_str(&format!("{indent}{}\n", parts[0]));
        } else {
            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
        }
    } else if let (Some((_, cp_split, _)), Some((enc_s, thr))) =
        (compress_info, compress_call_args)
    {
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(cp_split);
        let has_early_ret = !post_guards.is_empty()
            || inlined
                .steps
                .iter()
                .any(|s| matches!(s, InlinedStep::EarlyReturn(_) | InlinedStep::TryReturn { .. } | InlinedStep::TryCatchReturn { .. }));
        let mut parts = pre_guards;
        if !has_early_ret {
            parts.extend(step_stmts);
            parts.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                parts.push(fs);
            }
            if let Some(expr) = ret_stmt
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
            {
                parts.push(format!(
                    "return __pyris_compress({expr}, request, {enc_s}, {thr});"
                ));
            } else {
                parts.push(format!(
                    "return __pyris_compress((() => {{ {ret_stmt} }})(), request, {enc_s}, {thr});"
                ));
            }
        } else {
            let mut inner = Vec::new();
            inner.extend(post_guards);
            inner.extend(step_stmts);
            inner.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                inner.push(fs);
            }
            inner.push(ret_stmt);
            parts.push(format!(
                "return __pyris_compress((() => {{ {} }})(), request, {enc_s}, {thr});",
                inner.join(" ")
            ));
        }
        if parts.len() == 1 {
            out.push_str(&format!("{indent}{}\n", parts[0]));
        } else {
            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
        }
    } else if let Some((_, pj_split, pj)) = pretty_json_info {
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(pj_split);
        let has_early_ret = !post_guards.is_empty()
            || inlined
                .steps
                .iter()
                .any(|s| matches!(s, InlinedStep::EarlyReturn(_) | InlinedStep::TryReturn { .. } | InlinedStep::TryCatchReturn { .. }));
        let mut parts = pre_guards;
        let space = pj.space;
        let query = &pj.query;
        let force = pj.force;
        let wrap_res = |expr: String| -> String {
            if force {
                format!("return __pyris_pretty_json({expr}, {space});")
            } else {
                format!(
                    "const __pr = {expr}; return (__queryStart > 0 && __pyris_query(__url, __queryStart, {query:?}) !== undefined) ? __pyris_pretty_json(__pr, {space}) : __pr;"
                )
            }
        };
        if !has_early_ret {
            parts.extend(step_stmts);
            parts.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                parts.push(fs);
            }
            if let Some(expr) = ret_stmt
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
            {
                parts.push(wrap_res(expr.to_string()));
            } else {
                parts.push(wrap_res(format!("(() => {{ {ret_stmt} }})()")));
            }
        } else {
            let mut inner = Vec::new();
            inner.extend(post_guards);
            inner.extend(step_stmts);
            inner.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                inner.push(fs);
            }
            inner.push(ret_stmt);
            parts.push(wrap_res(format!("(() => {{ {} }})()", inner.join(" "))));
        }
        if parts.len() == 1 && !parts[0].contains(';') {
            out.push_str(&format!("{indent}{}\n", parts[0]));
        } else {
            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
        }
    } else if let (Some((_, et_split, _)), Some((weak_s, ret_s))) = (etag_info, etag_call_args) {
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(et_split);
        let has_early_ret = !post_guards.is_empty()
            || inlined
                .steps
                .iter()
                .any(|s| matches!(s, InlinedStep::EarlyReturn(_) | InlinedStep::TryReturn { .. } | InlinedStep::TryCatchReturn { .. }));
        let mut parts = pre_guards;
        if !has_early_ret {
            parts.extend(step_stmts);
            parts.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                parts.push(fs);
            }
            if let Some(expr) = ret_stmt
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
            {
                parts.push(format!(
                    "return __pyris_etag({expr}, request, {weak_s}, {ret_s});"
                ));
            } else {
                parts.push(format!(
                    "return __pyris_etag((() => {{ {ret_stmt} }})(), request, {weak_s}, {ret_s});"
                ));
            }
        } else {
            let mut inner = Vec::new();
            inner.extend(post_guards);
            inner.extend(step_stmts);
            inner.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                inner.push(fs);
            }
            inner.push(ret_stmt);
            parts.push(format!(
                "return __pyris_etag((() => {{ {} }})(), request, {weak_s}, {ret_s});",
                inner.join(" ")
            ));
        }
        if parts.len() == 1 {
            out.push_str(&format!("{indent}{}\n", parts[0]));
        } else {
            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
        }
    } else if logger_info.is_some() || (timing_info.is_some() && (tm_setup.is_some() || tm_finish.is_some())) {
        let split_idx = [
            logger_info.map(|(_, s, _)| s),
            timing_info.map(|(_, s, _)| s),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap();
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(split_idx);
        let mut pre_stmts: Vec<(usize, String)> = Vec::new();
        let mut lf_ref_opt: Option<String> = None;
        if let Some((lg_idx, _, lg)) = logger_info {
            let (pre_stmt, lf_ref) = emit_logger_pre_stmt(lg);
            pre_stmts.push((lg_idx, pre_stmt));
            lf_ref_opt = Some(lf_ref);
        }
        if let Some((tm_idx, _, _)) = timing_info {
            if let Some(setup) = tm_setup {
                pre_stmts.push((tm_idx, setup));
            }
        }
        pre_stmts.sort_by_key(|(idx, _)| *idx);
        let mut parts = pre_guards;
        for (_, ps) in pre_stmts {
            parts.push(ps);
        }
        let has_early_ret = !post_guards.is_empty()
            || inlined
                .steps
                .iter()
                .any(|s| matches!(s, InlinedStep::EarlyReturn(_) | InlinedStep::TryReturn { .. } | InlinedStep::TryCatchReturn { .. }));
        let res_var = if tm_finish.is_some() { "__tr" } else { "__lr" };
        if !has_early_ret {
            parts.extend(step_stmts);
            parts.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                parts.push(fs);
            }
            if tm_finish.is_none() && lf_ref_opt.is_none() {
                parts.push(ret_stmt);
            } else if let Some(expr) = ret_stmt
                .strip_prefix("return ")
                .and_then(|s| s.strip_suffix(';'))
            {
                parts.push(format!("const {res_var} = {expr};"));
            } else {
                parts.push(format!("const {res_var} = (() => {{ {ret_stmt} }})();"));
            }
        } else {
            let mut inner = Vec::new();
            inner.extend(post_guards);
            inner.extend(step_stmts);
            inner.extend(inlined.preamble.iter().cloned());
            if let Some(fs) = flattened_stmts {
                inner.push(fs);
            }
            inner.push(ret_stmt);
            if tm_finish.is_none() && lf_ref_opt.is_none() {
                parts.extend(inner);
            } else {
                parts.push(format!("const {res_var} = (() => {{ {} }})();", inner.join(" ")));
            }
        }
        match (tm_finish, lf_ref_opt) {
            (Some(finish), Some(lf_ref)) => {
                parts.push(format!("const __lr = {finish};"));
                parts.push(format!(
                    "__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);"
                ));
                parts.push("return __lr;".to_string());
            }
            (Some(finish), None) => {
                parts.push(format!("return {finish};"));
            }
            (None, Some(lf_ref)) => {
                parts.push(format!(
                    "__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);"
                ));
                parts.push("return __lr;".to_string());
            }
            (None, None) => {}
        }
        out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
    } else if auth_guards.is_empty()
        && step_stmts.is_empty()
        && inlined.preamble.is_empty()
        && flattened_stmts.is_none()
    {
        out.push_str(&format!("{indent}{ret_stmt}\n"));
    } else {
        let mut parts = Vec::new();
        parts.extend(auth_guards);
        parts.extend(step_stmts);
        // Round 44: For pure JSX render preambles (`let __m...` / `const __hd...`) with no user calls,
        // hoist `if (__isHead) return <head_resp>;` before the preamble so HEAD skips the render loop.
        let can_hoist_head = head_aware
            && !inlined.preamble.is_empty()
            && !inlined.has_user_call
            && inlined.preamble.iter().all(|p| {
                p.starts_with("let __m") || p.starts_with("const __hd")
            });
        if can_hoist_head {
            if let Some(after_q) = ret_stmt
                .strip_prefix("return __isHead ? ")
                .and_then(|s| s.strip_suffix(';'))
            {
                if let Some((head_resp, get_resp)) = after_q.split_once(" : ") {
                    parts.push(format!("if (__isHead) return {head_resp};"));
                    parts.extend(inlined.preamble.iter().cloned());
                    parts.push(format!("return {get_resp};"));
                    out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
                    return true;
                }
            }
        }
        parts.extend(inlined.preamble.iter().cloned());
        if let Some(fs) = flattened_stmts {
            parts.push(fs);
        }
        parts.push(ret_stmt);
        out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn emit_static_chain_return(
    out: &mut String,
    chain: &[String],
    head_aware: bool,
    allow_non_options_mw: bool,
    known_method: Option<&str>,
    needs_head_helper: bool,
    handler_code_map: &HashMap<String, String>,
    route_path: &str,
    req_route_meta: bool,
    header_pool: &mut FusedHeaderPool,
    chain_pool: &mut ChainPool,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
    async_catch: &str,
    inlined_on_error: Option<&InlineResponse>,
    inlined_not_found: Option<&InlineResponse>,
) {
    if let Some((inlined, mws)) = try_inline_chain(
        chain,
        &[],
        allow_non_options_mw,
        handler_code_map,
        official_mw,
        jsx_ctx,
        Some(route_path),
        inlined_on_error,
        inlined_not_found,
    ) {
        if emit_inlined_response_with_mws(
            out,
            "",
            &inlined,
            &mws,
            &[],
            head_aware,
            known_method,
            header_pool,
            async_catch,
            inlined_on_error,
        ) {
            return;
        }
    }
    emit_chain_return(
        out,
        "",
        chain,
        head_aware,
        needs_head_helper,
        req_route_meta.then_some(route_path),
        chain_pool,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_fetch_function(
    out: &mut String,
    app: &AppIR,
    regex_map: &HashMap<String, usize>,
    handler_code_map: &HashMap<String, String>,
    features: &RuntimeFeatures,
    jsx_ctx: &JsxContext,
    header_pool: &mut FusedHeaderPool,
    chain_pool: &mut ChainPool,
) -> Option<String> {
    let official_mw = collect_official_mw_bindings(app);
    let inlined_oe_opt = can_inline_on_error(app, jsx_ctx);
    let inlined_oe_for_throw = inlined_oe_opt
        .as_ref()
        .filter(|oe| oe.steps.is_empty());
    let inlined_nf_for_call = can_inline_not_found_for_explicit_call(app, jsx_ctx);
    let custom_oe_stmt: Option<String> = inlined_oe_opt.as_ref().map(|oe_inlined| {
        let mut s = String::new();
        emit_inlined_response_with_mws(
            &mut s,
            "",
            oe_inlined,
            &[],
            &[],
            false,
            None,
            header_pool,
            "",
            None,
        );
        s.trim().to_string()
    });
    let async_catch = if let Some(ref stmt) = custom_oe_stmt {
        stmt.clone()
    } else if features.needs_context && app.on_error.is_some() {
        "return __pyris_on_error(err, new __PyrisContext(request, pathname, env, executionCtx));"
            .to_string()
    } else {
        "return __pyris_err(err);"
            .to_string()
    };
    out.push_str("function __pyris_fetch(request, env, executionCtx) {\n");
    out.push_str("  const __url = request.url;\n");
    out.push_str("  const __pathStart = __url.charCodeAt(4) === 58 || __url.charCodeAt(5) === 58 ? __url.indexOf(\"/\", 8) : __url.indexOf(\"/\", __url.indexOf(\"://\") + 3);\n");
    let needs_path_decode = features.needs_context
        || !app.middlewares.is_empty()
        || !app.dynamic_stmts.is_empty()
        || app
            .routes
            .iter()
            .any(|r| !r.path.is_static() || !r.path.raw.is_ascii());
    let path_decl = if !app.strict || needs_path_decode {
        "let"
    } else {
        "const"
    };
    let query_hdr_start = out.len();
    let emitted_query_start = features.needs_query_helper
        || features.needs_query_obj_helper
        || features.needs_queries_helper
        || features.needs_query_all_helper
        || features.needs_queries_all_helper;
    if emitted_query_start {
        out.push_str("  const __queryStart = __pathStart === -1 ? -1 : __url.indexOf(\"?\", __pathStart);\n");
        out.push_str(&format!(
            "  {path_decl} pathname = __pathStart === -1 || __pathStart + 1 === __url.length ? \"/\" : (__queryStart === -1 ? __url.slice(__pathStart) : __url.slice(__pathStart, __queryStart));\n"
        ));
    } else {
        // Optimization 18 & v1.1.0: Root-path O(1) interned "/" fast path + single `__pathStart === -1` check
        out.push_str("  let __q;\n");
        out.push_str(&format!(
            "  {path_decl} pathname = __pathStart === -1 || __pathStart + 1 === __url.length ? \"/\" : ((__q = __url.indexOf(\"?\", __pathStart)) === -1 ? __url.slice(__pathStart) : __url.slice(__pathStart, __q));\n"
        ));
    }
    let query_hdr_end = out.len();

    if needs_path_decode {
        out.push_str("  if (pathname.length > 1 && pathname.indexOf(\"%\") !== -1) pathname = __pyris_dec_path(pathname);\n");
    }

    if !app.strict {
        out.push_str(
            "  if (pathname.length > 1 && pathname.charCodeAt(pathname.length - 1) === 47) pathname = pathname.slice(0, -1);\n",
        );
    }

    out.push_str("  const method = request.method;\n");
    // Optimization 14: Omit outer try/catch on pure zero-context fast path
    if features.needs_fetch_try {
        out.push_str("  try {\n");
    }

    let mut static_by_method: BTreeMap<String, BTreeMap<String, Vec<&RouteEntry>>> =
        BTreeMap::new();
    let mut dynamic_by_method: BTreeMap<String, Vec<&RouteEntry>> = BTreeMap::new();
    let mut all_static: BTreeMap<String, Vec<&RouteEntry>> = BTreeMap::new();
    let mut all_dynamic: Vec<&RouteEntry> = Vec::new();

    for route in &app.routes {
        let key = normalized_static_key(app, &route.path.raw);

        if route.method == HttpMethod::All {
            if route.path.is_static() {
                all_static.entry(key).or_default().push(route);
            } else {
                all_dynamic.push(route);
            }
        } else {
            let m = route.method.as_str().to_string();
            if route.path.is_static() {
                static_by_method
                    .entry(m)
                    .or_default()
                    .entry(key)
                    .or_default()
                    .push(route);
            } else {
                dynamic_by_method.entry(m).or_default().push(route);
            }
        }
    }

    let mut methods: Vec<String> = static_by_method
        .keys()
        .chain(dynamic_by_method.keys())
        .cloned()
        .collect();
    methods.sort();
    methods.dedup();
    // Place GET first for hottest branch ordering
    if let Some(pos) = methods.iter().position(|m| m == "GET") {
        let get = methods.remove(pos);
        methods.insert(0, get);
    }

    let has_get = methods.iter().any(|m| m == "GET");
    let has_head = methods.iter().any(|m| m == "HEAD");
    let method_var = if has_get && !has_head {
        out.push_str("    const __isHead = method === \"HEAD\";\n");
        out.push_str("    const __m = __isHead ? \"GET\" : method;\n");
        "__m"
    } else {
        // Optimization 40: Omit redundant `const __m = method;` when no HEAD-to-GET rewrite is needed
        "method"
    };

    let emit_trie_for_root = |out: &mut String,
                              root: &TrieNode,
                              body_ind: &str,
                              allow_non_options_mw: bool,
                              known_method: Option<&str>,
                              header_pool: &mut FusedHeaderPool,
                              chain_pool: &mut ChainPool| {
        emit_trie(out, root, body_ind, &mut |buf, ind, route, params| {
            if let Some((inlined, mws)) = try_inline_chain(
                &route.chain,
                params,
                allow_non_options_mw,
                handler_code_map,
                &official_mw,
                jsx_ctx,
                route.route_path.as_deref(),
                inlined_oe_for_throw,
                inlined_nf_for_call.as_ref(),
            ) {
                if emit_inlined_response_with_mws(
                    buf,
                    ind,
                    &inlined,
                    &mws,
                    params,
                    route.head_aware,
                    known_method,
                    header_pool,
                    &async_catch,
                    inlined_oe_for_throw,
                ) {
                    return;
                }
            }
            let ctx_ctor = build_ctx_ctor(
                features.req_route_meta,
                features.req_param,
                route.route_path.as_deref(),
                params,
            );
            let head_arg = if route.head_aware { "__isHead" } else { "false" };
            let head_suffix = if features.needs_head_helper {
                format!(", {head_arg}")
            } else {
                String::new()
            };
            if route.chain.len() == 1 {
                buf.push_str(&format!(
                    "{ind}return __pyris_single({}, {ctx_ctor}{head_suffix});\n",
                    route.chain[0]
                ));
            } else if route.chain.len() == 2 {
                buf.push_str(&format!(
                    "{ind}return __pyris_compose2({}, {}, {ctx_ctor}{head_suffix});\n",
                    route.chain[0], route.chain[1]
                ));
            } else {
                let idx = chain_pool.intern(&route.chain);
                buf.push_str(&format!(
                    "{ind}return __pyris_compose_head(__CH_{idx}, {ctx_ctor}{head_suffix});\n"
                ));
            }
        });
    };

    // Unified single-switch method dispatch (merges static O(1) switch + compiled Segment Trie)
    let has_any_routes = !methods.is_empty() || !all_static.is_empty() || !all_dynamic.is_empty();
    if has_any_routes {
        let single_method_if =
            methods.len() == 1 && all_static.is_empty() && all_dynamic.is_empty();
        if !single_method_if {
            out.push_str(&format!("    switch ({method_var}) {{\n"));
        }
        for m in &methods {
            let mut merged_static: BTreeMap<String, Vec<&RouteEntry>> = BTreeMap::new();
            if let Some(map) = static_by_method.get(m) {
                for (path, entries) in map {
                    merged_static
                        .entry(path.clone())
                        .or_default()
                        .extend(entries.iter().copied());
                }
            }
            for (path, entries) in &all_static {
                merged_static
                    .entry(path.clone())
                    .or_default()
                    .extend(entries.iter().copied());
            }

            let mut merged_dyn: Vec<&RouteEntry> = Vec::new();
            if let Some(list) = dynamic_by_method.get(m) {
                merged_dyn.extend(list.iter().copied());
            }
            merged_dyn.extend(all_dynamic.iter().copied());
            merged_dyn.sort_by_key(|r| r.order);

            if merged_static.is_empty() && merged_dyn.is_empty() {
                continue;
            }

            let head_aware = has_get && !has_head && m == "GET";
            let allow_non_options_mw = m != "OPTIONS";
            let body_ind = if single_method_if {
                out.push_str(&format!("    if ({method_var} === {m:?}) {{\n"));
                "      "
            } else {
                out.push_str(&format!("      case {m:?}: {{\n"));
                "        "
            };

            if !merged_static.is_empty() {
                let mut groups: Vec<(Vec<&str>, String)> = Vec::new();
                let mut group_idx: HashMap<String, usize> = HashMap::new();
                for (path, entries) in &merged_static {
                    let chain = build_route_chain(app, entries);
                    let mut stmt = String::new();
                    emit_static_chain_return(
                        &mut stmt,
                        &chain,
                        head_aware,
                        allow_non_options_mw,
                        Some(m.as_str()),
                        features.needs_head_helper,
                        handler_code_map,
                        path.as_str(),
                        features.req_route_meta,
                        header_pool,
                        chain_pool,
                        &official_mw,
                        jsx_ctx,
                        &async_catch,
                        inlined_oe_for_throw,
                        inlined_nf_for_call.as_ref(),
                    );
                    if let Some(&idx) = group_idx.get(&stmt) {
                        groups[idx].0.push(path.as_str());
                    } else {
                        let idx = groups.len();
                        group_idx.insert(stmt.clone(), idx);
                        groups.push((vec![path.as_str()], stmt));
                    }
                }
                // Optimization 28: Use direct `if (pathname === ...)` when a method has only 1-2 static routes
                if merged_static.len() <= 2 {
                    for (paths, stmt) in groups {
                        let cond = paths
                            .iter()
                            .map(|p| format!("pathname === {p:?}"))
                            .collect::<Vec<_>>()
                            .join(" || ");
                        out.push_str(&format!("{body_ind}if ({cond}) {stmt}"));
                    }
                } else {
                    out.push_str(&format!("{body_ind}switch (pathname) {{\n"));
                    for (paths, stmt) in groups {
                        for p in &paths[..paths.len() - 1] {
                            out.push_str(&format!("{body_ind}  case {p:?}:\n"));
                        }
                        let last = paths[paths.len() - 1];
                        out.push_str(&format!("{body_ind}  case {last:?}: {stmt}"));
                    }
                    out.push_str(&format!("{body_ind}}}\n"));
                }
            }

            if !merged_dyn.is_empty() {
                let mut root = TrieNode::default();
                for group in group_same_pattern_dynamic(app, &merged_dyn) {
                    let first = group[0];
                    let chain = build_route_chain(app, &group);
                    root.insert(
                        &first.path.segments,
                        TrieRoute {
                            order: first.order,
                            chain,
                            head_aware,
                            route_path: Some(first.path.raw.clone()),
                        },
                        regex_map,
                    );
                }
                out.push_str(&format!("{body_ind}const __plen = pathname.length;\n"));
                emit_trie_for_root(
                    out,
                    &root,
                    body_ind,
                    allow_non_options_mw,
                    Some(m.as_str()),
                    header_pool,
                    chain_pool,
                );
            }

            if single_method_if {
                out.push_str("    }\n");
            } else {
                out.push_str("        break;\n");
                out.push_str("      }\n");
            }
        }

        if !all_static.is_empty() || !all_dynamic.is_empty() {
            out.push_str("      default: {\n");
            if !all_static.is_empty() {
                let mut groups: Vec<(Vec<&str>, String)> = Vec::new();
                let mut group_idx: HashMap<String, usize> = HashMap::new();
                for (path, entries) in &all_static {
                    let chain = build_route_chain(app, entries);
                    let mut stmt = String::new();
                    emit_static_chain_return(
                        &mut stmt,
                        &chain,
                        false,
                        false,
                        None,
                        features.needs_head_helper,
                        handler_code_map,
                        path.as_str(),
                        features.req_route_meta,
                        header_pool,
                        chain_pool,
                        &official_mw,
                        jsx_ctx,
                        &async_catch,
                        inlined_oe_for_throw,
                        inlined_nf_for_call.as_ref(),
                    );
                    if let Some(&idx) = group_idx.get(&stmt) {
                        groups[idx].0.push(path.as_str());
                    } else {
                        let idx = groups.len();
                        group_idx.insert(stmt.clone(), idx);
                        groups.push((vec![path.as_str()], stmt));
                    }
                }
                if all_static.len() <= 2 {
                    for (paths, stmt) in groups {
                        let cond = paths
                            .iter()
                            .map(|p| format!("pathname === {p:?}"))
                            .collect::<Vec<_>>()
                            .join(" || ");
                        out.push_str(&format!("        if ({cond}) {stmt}"));
                    }
                } else {
                    out.push_str("        switch (pathname) {\n");
                    for (paths, stmt) in groups {
                        for p in &paths[..paths.len() - 1] {
                            out.push_str(&format!("          case {p:?}:\n"));
                        }
                        let last = paths[paths.len() - 1];
                        out.push_str(&format!("          case {last:?}: {stmt}"));
                    }
                    out.push_str("        }\n");
                }
            }
            if !all_dynamic.is_empty() {
                let mut all_root = TrieNode::default();
                let mut sorted_all = all_dynamic.clone();
                sorted_all.sort_by_key(|r| r.order);
                for group in group_same_pattern_dynamic(app, &sorted_all) {
                    let first = group[0];
                    let chain = build_route_chain(app, &group);
                    all_root.insert(
                        &first.path.segments,
                        TrieRoute {
                            order: first.order,
                            chain,
                            head_aware: false,
                            route_path: Some(first.path.raw.clone()),
                        },
                        regex_map,
                    );
                }
                out.push_str("        const __plen = pathname.length;\n");
                emit_trie_for_root(
                    out,
                    &all_root,
                    "        ",
                    false,
                    None,
                    header_pool,
                    chain_pool,
                );
            }
            out.push_str("        break;\n");
            out.push_str("      }\n");
        }

        if !single_method_if {
            out.push_str("    }\n");
        }
    }

    // 3. Hybrid dynamic fallback + 404 fallback (still executes scoped & global middlewares)
    let mut global_mws: Vec<(usize, String)> = Vec::new();
    for mw in &app.middlewares {
        if mw.path.raw == "*" || mw.path.raw == "/*" {
            for h in &mw.handlers {
                global_mws.push((mw.order, h.id.clone()));
            }
        }
    }
    global_mws.sort_by_key(|(o, _)| *o);
    let global_mw_ids: Vec<String> = global_mws.into_iter().map(|(_, id)| id).collect();

    let has_dyn_ctx = !app.dynamic_stmts.is_empty();
    let nf_ctx_expr = if has_dyn_ctx {
        "__dynC"
    } else {
        "new __PyrisContext(request, pathname, env, executionCtx)"
    };
    if has_dyn_ctx {
        let head_arg = if has_get && !has_head { "__isHead" } else { "false" };
        let dyn_mws_arg = if global_mw_ids.is_empty() {
            "[]".to_string()
        } else {
            let idx = chain_pool.intern(&global_mw_ids);
            format!("__CH_{idx}")
        };
        out.push_str("    const __dynC = new __PyrisContext(request, pathname, env, executionCtx);\n");
        out.push_str(&format!(
            "    const __dynRes = __pyris_dyn.dispatch({method_var}, pathname, __dynC, {head_arg}, {dyn_mws_arg});\n"
        ));
        out.push_str("    if (__dynRes !== null) return __dynRes;\n");
    }

    let fuse_404_mw = can_fuse_404_middlewares(app, handler_code_map, &official_mw, jsx_ctx);
    let nf_head_suffix = if features.needs_head_helper {
        if has_get && !has_head {
            ", __isHead"
        } else {
            ", method === \"HEAD\""
        }
    } else {
        ""
    };
    if global_mw_ids.is_empty() && app.middlewares.is_empty() {
        if app.not_found.is_none() {
            out.push_str("    return new Response(\"404 Not Found\", __NOT_FOUND_404);\n");
        } else if let Some(nf_inlined) = can_inline_not_found(app, jsx_ctx) {
            // Optimization 30: Zero-context custom notFound handler inlining
            emit_inlined_response_with_mws(out, "    ", &nf_inlined, &[], &[], false, None, header_pool, "", None);
        } else {
            out.push_str(&format!("    return __pyris_not_found({nf_ctx_expr});\n"));
        }
    } else if fuse_404_mw {
        // Optimization 9 & Round 13: Zero-context fused 404 (static headers + auth guards)
        let mut sorted_mws: Vec<_> = app.middlewares.iter().collect();
        sorted_mws.sort_by_key(|m| m.order);

        let mut parsed_entries: Vec<(&str, StaticHeaderMw)> = Vec::new();
        let mut parsed_excepts: Vec<&[crate::path::ParsedPath]> = Vec::new();
        for mw in &sorted_mws {
            for h in &mw.handlers {
                if let Some(m) = handler_code_map
                    .get(&h.id)
                    .and_then(|mc| extract_static_header_middleware(mc, &official_mw))
                {
                    parsed_entries.push((mw.path.raw.as_str(), m));
                    parsed_excepts.push(mw.except_paths.as_slice());
                }
            }
        }

        let global_logger: Option<(String, String)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p == "*" || *p == "/*")
            .find_map(|(_, m)| m.loggers.first().map(emit_logger_pre_stmt));
        let scoped_logger: Option<(&str, LoggerMw)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p != "*" && *p != "/*")
            .find_map(|(p, m)| m.loggers.first().map(|lg| (*p, lg.clone())));
        let global_timing: Option<(Option<String>, Option<String>)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p == "*" || *p == "/*")
            .find_map(|(_, m)| {
                m.timings
                    .first()
                    .map(|tm| emit_timing_setup_and_finish(tm, false, "__tr"))
            })
            .filter(|(_, fin)| fin.is_some());
        let scoped_timing: Option<(&str, TimingMw)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p != "*" && *p != "/*")
            .find_map(|(p, m)| m.timings.first().filter(|t| t.enabled).map(|tm| (*p, tm.clone())));
        let global_compress: Option<CompressMw> = parsed_entries
            .iter()
            .filter(|(p, _)| *p == "*" || *p == "/*")
            .find_map(|(_, m)| m.compresses.first().cloned());
        let scoped_compress: Option<(&str, CompressMw)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p != "*" && *p != "/*")
            .find_map(|(p, m)| m.compresses.first().map(|cp| (*p, cp.clone())));
        let global_cache: Option<CacheMw> = parsed_entries
            .iter()
            .filter(|(p, _)| *p == "*" || *p == "/*")
            .find_map(|(_, m)| m.caches.first().cloned());
        let scoped_cache: Option<(&str, CacheMw)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p != "*" && *p != "/*")
            .find_map(|(p, m)| m.caches.first().map(|ca| (*p, ca.clone())));
        if let Some((pre_stmt, _)) = &global_logger {
            out.push_str(&format!("    {pre_stmt}\n"));
        }
        if let Some((Some(setup), _)) = &global_timing {
            out.push_str(&format!("    {setup}\n"));
        }
        if let Some(ca) = &global_cache {
            let (fn_name, ca_args) = format_cache_call_args(ca);
            out.push_str(&format!(
                "    return {fn_name}(request, executionCtx, {ca_args}, () => {{\n"
            ));
        } else if global_logger.is_some() || global_timing.is_some() || global_compress.is_some() {
            let rv = if global_compress.is_some() {
                "__cr"
            } else if global_timing.is_some() {
                "__tr"
            } else {
                "__lr"
            };
            out.push_str(&format!("    const {rv} = (() => {{\n"));
        }

        let global_req_id: Option<(String, Option<String>)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p == "*" || *p == "/*")
            .find_map(|(_, m)| {
                m.request_ids.first().map(|rid| {
                    (
                        emit_request_id_stmt(rid),
                        rid.header_name.as_ref().map(|h| h.to_ascii_lowercase()),
                    )
                })
            });
        let scoped_req_id: Option<(&str, String, Option<String>)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p != "*" && *p != "/*")
            .find_map(|(p, m)| {
                m.request_ids.first().map(|rid| {
                    (
                        *p,
                        emit_request_id_stmt(rid),
                        rid.header_name.as_ref().map(|h| h.to_ascii_lowercase()),
                    )
                })
            });
        if let Some((rid_stmt, _)) = &global_req_id {
            out.push_str(&format!("    {rid_stmt}\n"));
        }

        // Round 75: Base 404 response (default text or Zero-Context custom app.notFound)
        let base_nf_res = if let Some(custom_nf) = can_inline_not_found_body(app, jsx_ctx) {
            custom_nf
        } else {
            InlineResponse {
                kind: InlineKind::Text,
                body_expr: "\"404 Not Found\"".to_string(),
                status: 404,
                status_expr: None,
                extra_headers: Vec::new(),
                dyn_headers: Vec::new(),
                preamble: Vec::new(),
                steps: Vec::new(),
                has_user_call: false,
                is_async: false,
            }
        };

        // Precompute global-header 404 return statement for async custom guard fallthrough
        let global_hdr_mws_for_404: Vec<StaticHeaderMw> = parsed_entries
            .iter()
            .filter(|(p, m)| {
                (*p == "*" || *p == "/*")
                    && (!m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
            })
            .map(|(_, m)| StaticHeaderMw {
                pre: m.pre.clone(),
                post: m.post.clone(),
                post_delete: m.post_delete.clone(),
                ..Default::default()
            })
            .collect();
        let global_404_ret_stmt = if app.not_found.is_none() && global_hdr_mws_for_404.is_empty() {
            "return new Response(\"404 Not Found\", __NOT_FOUND_404);".to_string()
        } else {
            build_inlined_return_stmt(&base_nf_res, &global_hdr_mws_for_404, false, header_pool, None)
                .unwrap_or_else(|| {
                    "return new Response(\"404 Not Found\", __NOT_FOUND_404);".to_string()
                })
        };

        let mut emitted_unconditional_404 = false;

        // Emit any auth/csrf/custom/cors guards in middleware order with outer global post headers
        for (i, (mw_path, mw_val)) in parsed_entries.iter().enumerate() {
            let has_custom_guard = mw_val
                .custom_steps
                .iter()
                .any(|s| matches!(s, CustomMwStep::Guard { .. } | CustomMwStep::Stmt(_)));
            if mw_val.cors.is_none()
                && mw_val.bearer_tokens.is_empty()
                && mw_val.basic_auths.is_empty()
                && mw_val.csrf_guards.is_empty()
                && mw_val.ip_restrictions.is_empty()
                && mw_val.some_guards.is_empty()
                && mw_val.method_overrides.is_empty()
                && !mw_val.trailing_slashes.iter().any(|ts| ts.always_redirect)
                && mw_val.body_limits.is_empty()
                && mw_val.jwt_auths.is_empty()
                && mw_val.mounts.is_empty()
                && !has_custom_guard
            {
                continue;
            }
            let mut sync_guards = Vec::new();
            let mut async_guards = Vec::new();
            let mut entered_async_nf = false;
            if let Some(cm) = &mw_val.cors {
                let outer_global: Vec<&StaticHeaderMw> = parsed_entries[..i]
                    .iter()
                    .filter(|(op, _)| *op == "*" || *op == "/*")
                    .map(|(_, outer)| outer)
                    .collect();
                sync_guards.push(emit_cors_preflight_guard(cm, &outer_global, header_pool));
            }
            if has_custom_guard {
                let nf_prefix = format!("__pyris_nf{i}_");
                let outer_global: Vec<&StaticHeaderMw> = parsed_entries[..i]
                    .iter()
                    .filter(|(op, _)| *op == "*" || *op == "/*")
                    .map(|(_, outer)| outer)
                    .collect();
                // On 404 paths, SetVar steps are skipped so all SetVars are effectively unused.
                let skip_all_setvars = vec![true; mw_val.custom_steps.len()];
                let mut pending_inline_header: Option<(String, String)> = None;
                for (step_idx, step) in mw_val.custom_steps.iter().enumerate() {
                    if mw_val.custom_steps_is_async
                        && mw_val
                            .custom_steps_first_async_idx
                            .is_some_and(|first| step_idx >= first)
                    {
                        entered_async_nf = true;
                    }
                    let target = if entered_async_nf {
                        &mut async_guards
                    } else {
                        &mut sync_guards
                    };
                    match step {
                        CustomMwStep::LocalConst { ident, expr } => {
                            if let Some(bare_hdr) = strip_header_nullish_undef(expr) {
                                if can_inline_header_const_into_next_guard(
                                    &mw_val.custom_steps,
                                    step_idx,
                                    ident,
                                    &skip_all_setvars,
                                ) {
                                    pending_inline_header =
                                        Some((ident.clone(), bare_hdr.to_string()));
                                    continue;
                                }
                            }
                            let local_id = ident.replace("__PYRIS_MW_", &nf_prefix);
                            let local_expr = expr.replace("__PYRIS_MW_", &nf_prefix);
                            target.push(format!("const {local_id} = {local_expr};"));
                        }
                        CustomMwStep::Stmt(stmt) => {
                            target.push(stmt.replace("__PYRIS_MW_", &nf_prefix));
                        }
                        CustomMwStep::Guard {
                            cond,
                            res,
                            is_throw,
                        } => {
                            let cond_raw =
                                if let Some((inl_id, inl_expr)) = pending_inline_header.take() {
                                    cond.replace(&inl_id, &inl_expr)
                                } else {
                                    cond.clone()
                                };
                            let cond_js = cond_raw.replace("__PYRIS_MW_", &nf_prefix);
                            if let Some(ret_stmt) = emit_custom_guard_return(
                                res,
                                *is_throw,
                                &outer_global,
                                &nf_prefix,
                                false,
                                header_pool,
                            ) {
                                target.push(format!("if ({cond_js}) {ret_stmt}"));
                            }
                        }
                        CustomMwStep::SetVar { .. } => {}
                    }
                }
            }
            if mw_val.custom_steps_is_async {
                entered_async_nf = true;
            }
            let guards = if entered_async_nf {
                &mut async_guards
            } else {
                &mut sync_guards
            };
            for tok in &mw_val.bearer_tokens {
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
                h.insert("www-authenticate".to_string(), "Bearer realm=\"\"".to_string());
                for (op, outer) in &parsed_entries[..i] {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.pre {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                    }
                }
                for (op, outer) in parsed_entries[..i].iter().rev() {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.post {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                        for k in &outer.post_delete {
                            h.remove(&k.to_ascii_lowercase());
                        }
                    }
                }
                let hdr = header_pool.intern(401, h);
                let expected = format!("Bearer {tok}");
                guards.push(format!(
                    "if (request.headers.get(\"authorization\") !== {expected:?}) return new Response(\"Unauthorized\", {hdr});"
                ));
            }
            for ba in &mw_val.basic_auths {
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
                let escaped_realm = ba.realm.replace('\\', "\\\\").replace('"', "\\\"");
                h.insert(
                    "www-authenticate".to_string(),
                    format!("Basic realm=\"{escaped_realm}\""),
                );
                for (op, outer) in &parsed_entries[..i] {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.pre {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                    }
                }
                for (op, outer) in parsed_entries[..i].iter().rev() {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.post {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                        for k in &outer.post_delete {
                            h.remove(&k.to_ascii_lowercase());
                        }
                    }
                }
                let hdr = header_pool.intern(401, h);
                let expected_full = format!("Basic {}", ba.expected_b64);
                let expected_b64 = &ba.expected_b64;
                let msg = &ba.invalid_message;
                if mw_val.basic_auths.len() == 1 {
                    guards.push(format!(
                        "const __ba{i} = request.headers.get(\"authorization\"); if (__ba{i} !== {expected_full:?} && (!__ba{i} || !__BASIC_AUTH_RE.test(__ba{i}) || __ba{i}.trim().slice(5).trim() !== {expected_b64:?})) return new Response({msg:?}, {hdr});"
                    ));
                } else {
                    guards.push(format!(
                        "{{ const __ba = request.headers.get(\"authorization\"); if (__ba !== {expected_full:?} && (!__ba || !__BASIC_AUTH_RE.test(__ba) || __ba.trim().slice(5).trim() !== {expected_b64:?})) return new Response({msg:?}, {hdr}); }}"
                    ));
                }
            }
            for (ci, cg) in mw_val.csrf_guards.iter().enumerate() {
                if cg.is_async() {
                    entered_async_nf = true;
                }
                let mut h = BTreeMap::new();
                for (op, outer) in &parsed_entries[..i] {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.pre {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                    }
                }
                for (op, outer) in parsed_entries[..i].iter().rev() {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.post {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                        for k in &outer.post_delete {
                            h.remove(&k.to_ascii_lowercase());
                        }
                    }
                }
                let hdr = header_pool.intern(403, h);
                let ret_403 = format!("return new Response(\"Forbidden\", {hdr});");
                let csrf_target = if entered_async_nf {
                    &mut async_guards
                } else {
                    &mut sync_guards
                };
                csrf_target.push(emit_csrf_guard_js_with_ret(
                    cg,
                    &ret_403,
                    false,
                    i * 16 + ci,
                ));
            }
            let guards = if entered_async_nf {
                &mut async_guards
            } else {
                &mut sync_guards
            };
            for (ii, ir) in mw_val.ip_restrictions.iter().enumerate() {
                let mut h = BTreeMap::new();
                for (op, outer) in &parsed_entries[..i] {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.pre {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                    }
                }
                h.entry("content-type".to_string())
                    .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
                for (op, outer) in parsed_entries[..i].iter().rev() {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.post {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                        for k in &outer.post_delete {
                            h.remove(&k.to_ascii_lowercase());
                        }
                    }
                }
                let hdr = header_pool.intern(403, h);
                guards.push(emit_ip_restriction_guard_js(ir, &hdr, i * 16 + ii));
            }
            for (si, branches) in mw_val.some_guards.iter().enumerate() {
                let outer_global: Vec<&StaticHeaderMw> = parsed_entries[..i]
                    .iter()
                    .filter(|(op, _)| *op == "*" || *op == "/*")
                    .map(|(_, outer)| outer)
                    .collect();
                guards.push(emit_some_guard_js(
                    branches,
                    &outer_global,
                    header_pool,
                    i * 16 + si,
                ));
            }
            for (mi, mo) in mw_val.method_overrides.iter().enumerate() {
                let (sync_js, async_js) =
                    emit_method_override_guard_parts(mo, i * 16 + mi, false);
                if let Some(js) = sync_js {
                    guards.push(js);
                }
                if let Some(js) = async_js {
                    guards.push(format!(
                        "if (method !== \"GET\") {{ const __mct_nf{i}_{mi} = request.headers.get(\"content-type\"); if (__mct_nf{i}_{mi} && (__mct_nf{i}_{mi}.startsWith(\"multipart/form-data\") || __mct_nf{i}_{mi}.startsWith(\"application/x-www-form-urlencoded\"))) return (async () => {{ try {{ {js} {global_404_ret_stmt} }} catch (err) {{ {async_catch} }} }})(); }}"
                    ));
                }
            }
            for ts in &mw_val.trailing_slashes {
                if ts.always_redirect {
                    let outer_global: Vec<&StaticHeaderMw> = parsed_entries[..i]
                        .iter()
                        .filter(|(op, _)| *op == "*" || *op == "/*")
                        .map(|(_, outer)| outer)
                        .collect();
                    guards.push(emit_trailing_slash_guard_js(ts, &outer_global, false));
                }
            }
            for bl in &mw_val.body_limits {
                let outer_global: Vec<&StaticHeaderMw> = parsed_entries[..i]
                    .iter()
                    .filter(|(op, _)| *op == "*" || *op == "/*")
                    .map(|(_, outer)| outer)
                    .collect();
                let hdr_413 = emit_body_limit_413_hdr(&outer_global, header_pool);
                let max_sz = bl.max_size;
                guards.push(format!(
                    "if (request.body) {{ if (request.headers.has(\"content-length\") && !request.headers.has(\"transfer-encoding\")) {{ if (parseInt(request.headers.get(\"content-length\") || \"0\", 10) > {max_sz}) return new Response(\"Payload Too Large\", {hdr_413}); }} else {{ return (async () => {{ try {{ const __bl = await __pyris_body_limit(request, {max_sz}); if (__bl === null) return new Response(\"Payload Too Large\", {hdr_413}); {global_404_ret_stmt} }} catch (err) {{ {async_catch} }} }})(); }} }}"
                ));
            }
            for (ji, jg) in mw_val.jwt_auths.iter().enumerate() {
                let outer_global: Vec<&StaticHeaderMw> = parsed_entries[..i]
                    .iter()
                    .filter(|(op, _)| *op == "*" || *op == "/*")
                    .map(|(_, outer)| outer)
                    .collect();
                let suffix = format!("nf{i}_{ji}");
                let (sync_js, async_js) =
                    emit_jwt_guard_parts(jg, &suffix, &outer_global, header_pool);
                guards.push(format!(
                    "{sync_js} return (async () => {{ try {{ {async_js} {global_404_ret_stmt} }} catch (err) {{ {async_catch} }} }})();"
                ));
            }
            for (mi, mt) in mw_val.mounts.iter().enumerate() {
                let uid = format!("nf{i}_{mi}");
                let sl = mount_strip_len(mw_path);
                let mount_js = emit_mount_guard_js(mt, sl, &uid);
                guards.push(format!(
                    "return (async () => {{ try {{ {mount_js} {global_404_ret_stmt} }} catch (err) {{ {async_catch} }} }})();"
                ));
            }
            if mw_val.custom_steps_is_async
                || mw_val.csrf_guards.iter().any(|cg| cg.is_async())
            {
                let sync_block = sync_guards.join(" ");
                let async_block = async_guards.join(" ");
                let async_ret = format!(
                    "return (async () => {{ try {{ {async_block} {global_404_ret_stmt} }} catch (err) {{ {async_catch} }} }})();"
                );
                let combined = if sync_block.is_empty() {
                    async_ret
                } else {
                    format!("{{ {sync_block} {async_ret} }}")
                };
                if *mw_path == "*" || *mw_path == "/*" {
                    if sync_block.is_empty() {
                        out.push_str(&format!("    {combined}\n"));
                    } else {
                        out.push_str(&format!("    {sync_block}\n    return (async () => {{ try {{ {async_block} {global_404_ret_stmt} }} catch (err) {{ {async_catch} }} }})();\n"));
                    }
                    emitted_unconditional_404 = true;
                } else if let Some(prefix) = mw_path.strip_suffix("/*") {
                    let prefix_slash = format!("{prefix}/");
                    out.push_str(&format!(
                        "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {combined}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    if (pathname === {mw_path:?}) {combined}\n"
                    ));
                }
            } else {
                let guard_block = sync_guards.join(" ");
                let except_list = parsed_excepts[i];
                let except_cond = if except_list.is_empty() {
                    None
                } else {
                    let parts: Vec<String> = except_list
                        .iter()
                        .map(|ep| {
                            if ep.raw == "*" || ep.raw == "/*" {
                                "true".to_string()
                            } else if let Some(prefix) = ep.raw.strip_suffix("/*") {
                                let prefix_slash = format!("{prefix}/");
                                format!("pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})")
                            } else {
                                format!("pathname === {:?}", ep.raw)
                            }
                        })
                        .collect();
                    if parts.len() == 1 {
                        Some(format!("!({})", parts[0]))
                    } else {
                        Some(format!("!({})", parts.join(" || ")))
                    }
                };
                if (*mw_path == "*" || *mw_path == "/*") && except_cond.is_none() {
                    out.push_str(&format!("    {guard_block}\n"));
                } else {
                    let base_cond = if *mw_path == "*" || *mw_path == "/*" {
                        None
                    } else if let Some(prefix) = mw_path.strip_suffix("/*") {
                        let prefix_slash = format!("{prefix}/");
                        Some(format!("(pathname === {prefix:?} || pathname.startsWith({prefix_slash:?}))"))
                    } else {
                        Some(format!("pathname === {mw_path:?}"))
                    };
                    let path_cond = match (base_cond, except_cond) {
                        (Some(b), Some(e)) => format!("{b} && {e}"),
                        (Some(b), None) => b,
                        (None, Some(e)) => e,
                        (None, None) => unreachable!(),
                    };
                    if sync_guards.len() == 1 {
                        if let Some(after_opt) = guard_block.strip_prefix("if (method === \"OPTIONS\") ") {
                            out.push_str(&format!(
                                "    if (method === \"OPTIONS\" && {path_cond}) {after_opt}\n"
                            ));
                            continue;
                        }
                        if let Some(after_csrf) = guard_block.strip_prefix(
                            "if (method !== \"GET\" && method !== \"HEAD\" && method !== \"OPTIONS\" && ",
                        ) {
                            out.push_str(&format!(
                                "    if (method !== \"GET\" && method !== \"HEAD\" && method !== \"OPTIONS\" && {path_cond} && {after_csrf}\n"
                            ));
                            continue;
                        }
                    }
                    let bare_cond = path_cond
                        .strip_prefix('(')
                        .and_then(|s| s.strip_suffix(')'))
                        .unwrap_or(&path_cond);
                    out.push_str(&format!("    if ({bare_cond}) {{ {guard_block} }}\n"));
                }
            }
        }

        // Round 76 (v0.6.0): Post-next hono/trailing-slash (!alwaysRedirect) on 404 in onion unwind order
        if !emitted_unconditional_404 && base_nf_res.status == 404 {
            for (i, (mw_path, mw_val)) in parsed_entries.iter().enumerate().rev() {
                for ts in &mw_val.trailing_slashes {
                    if !ts.always_redirect {
                        let outer_global: Vec<&StaticHeaderMw> = parsed_entries[..i]
                            .iter()
                            .filter(|(op, _)| *op == "*" || *op == "/*")
                            .map(|(_, outer)| outer)
                            .collect();
                        let guard = emit_trailing_slash_guard_js(ts, &outer_global, false);
                        if *mw_path == "*" || *mw_path == "/*" {
                            out.push_str(&format!("    {guard}\n"));
                        } else if let Some(prefix) = mw_path.strip_suffix("/*") {
                            let prefix_slash = format!("{prefix}/");
                            out.push_str(&format!(
                                "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {{ {guard} }}\n"
                            ));
                        } else {
                            out.push_str(&format!(
                                "    if (pathname === {mw_path:?}) {{ {guard} }}\n"
                            ));
                        }
                    }
                }
            }
        }

        if !emitted_unconditional_404 && base_nf_res.status == 404 {
            if let Some((mna_idx, mna_path)) = parsed_entries
                .iter()
                .enumerate()
                .find(|(_, (_, m))| m.has_method_not_allowed)
                .map(|(i, (p, _))| (i, *p))
            {
                let outer_mws: Vec<StaticHeaderMw> = parsed_entries[..mna_idx]
                    .iter()
                    .filter(|(op, om)| {
                        mw_path_covers(op, mna_path)
                            && (!om.pre.is_empty()
                                || !om.post.is_empty()
                                || !om.post_delete.is_empty()
                                || om.cors.is_some()
                                || !om.request_ids.is_empty())
                    })
                    .map(|(_, om)| StaticHeaderMw {
                        pre: om.pre.clone(),
                        post: om.post.clone(),
                        post_delete: om.post_delete.clone(),
                        cors: om.cors.clone(),
                        request_ids: om
                            .request_ids
                            .iter()
                            .map(|r| RequestIdMw {
                                limit_length: r.limit_length,
                                header_name: r.header_name.clone(),
                            })
                            .collect(),
                        ..Default::default()
                    })
                    .collect();
                let mut methods_by_path: Vec<(&str, &crate::path::ParsedPath, Vec<&str>)> =
                    Vec::new();
                for r in &app.routes {
                    if matches!(r.method, HttpMethod::All | HttpMethod::Head) {
                        continue;
                    }
                    let m_str = r.method.as_str();
                    if let Some((_, _, list)) =
                        methods_by_path.iter_mut().find(|(p, _, _)| *p == r.path.raw)
                    {
                        if !list.contains(&m_str) {
                            list.push(m_str);
                        }
                        if r.method == HttpMethod::Get && !list.contains(&"HEAD") {
                            list.push("HEAD");
                        }
                    } else {
                        let mut list = vec![m_str];
                        if r.method == HttpMethod::Get {
                            list.push("HEAD");
                        }
                        methods_by_path.push((r.path.raw.as_str(), &r.path, list));
                    }
                }
                if !methods_by_path.is_empty() {
                    let mut mna_block = String::new();
                    if methods_by_path.iter().all(|(_, pp, _)| pp.is_static()) {
                        let mut cases = Vec::new();
                        for (p_raw, _, list) in &methods_by_path {
                            let allow = list.join(", ");
                            let res_405 = InlineResponse {
                                status: 405,
                                status_expr: None,
                                body_expr: "\"Method Not Allowed\"".to_string(),
                                kind: InlineKind::Text,
                                extra_headers: vec![("Allow".to_string(), allow)],
                                dyn_headers: Vec::new(),
                                is_async: false,
                                has_user_call: false,
                                steps: Vec::new(),
                                preamble: Vec::new(),
                            };
                            if let Some(stmt) = build_inlined_return_stmt(
                                &res_405,
                                &outer_mws,
                                false,
                                header_pool,
                                None,
                            ) {
                                cases.push(format!("case {p_raw:?}: {stmt}"));
                            }
                        }
                        if !cases.is_empty() {
                            mna_block.push_str(&format!(
                                "switch (pathname) {{ {} }}",
                                cases.join(" ")
                            ));
                        }
                    } else {
                        let mut static_cases = Vec::new();
                        let mut dyn_checks = Vec::new();
                        for (p_raw, pp, list) in &methods_by_path {
                            let adds = list
                                .iter()
                                .map(|m| format!("__mna.add({m:?});"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            if pp.is_static() {
                                static_cases.push(format!("case {p_raw:?}: {adds} break;"));
                            } else if let Some(re) = parsed_path_to_js_regex(pp) {
                                dyn_checks.push(format!("if (/{re}/.test(pathname)) {{ {adds} }}"));
                            }
                        }
                        let base_405 = InlineResponse {
                            status: 405,
                            status_expr: None,
                            body_expr: "\"Method Not Allowed\"".to_string(),
                            kind: InlineKind::Text,
                            extra_headers: Vec::new(),
                            dyn_headers: Vec::new(),
                            is_async: false,
                            has_user_call: false,
                            steps: Vec::new(),
                            preamble: Vec::new(),
                        };
                        if let Some(base_stmt) = build_inlined_return_stmt(
                            &base_405,
                            &outer_mws,
                            false,
                            header_pool,
                            None,
                        ) {
                            let set_allow_stmt = if let Some(head) =
                                base_stmt.strip_suffix("return __r; }")
                            {
                                format!("{head}__r.headers.set(\"allow\", [...__mna].join(\", \")); return __r; }}")
                            } else if let Some(inner) = base_stmt
                                .strip_prefix("return ")
                                .and_then(|s| s.strip_suffix(';'))
                            {
                                format!("{{ const __r = {inner}; __r.headers.set(\"allow\", [...__mna].join(\", \")); return __r; }}")
                            } else {
                                base_stmt
                            };
                            let mut parts = vec!["const __mna = new Set();".to_string()];
                            if !static_cases.is_empty() {
                                parts.push(format!(
                                    "switch (pathname) {{ {} }}",
                                    static_cases.join(" ")
                                ));
                            }
                            parts.extend(dyn_checks);
                            parts.push(format!(
                                "if (__mna.size > 0 && !__mna.has(method)) {set_allow_stmt}"
                            ));
                            mna_block.push_str(&parts.join(" "));
                        }
                    }
                    if !mna_block.is_empty() {
                        if mna_path == "*" || mna_path == "/*" {
                            out.push_str(&format!("    {mna_block}\n"));
                        } else if let Some(prefix) = mna_path.strip_suffix("/*") {
                            let prefix_slash = format!("{prefix}/");
                            out.push_str(&format!(
                                "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {{ {mna_block} }}\n"
                            ));
                        } else {
                            out.push_str(&format!(
                                "    if (pathname === {mna_path:?}) {{ {mna_block} }}\n"
                            ));
                        }
                    }
                }
            }
        }

        let cors_entry: Option<(&str, CorsMw)> = parsed_entries
            .iter()
            .find_map(|(p, m)| m.cors.as_ref().map(|c| (*p, c.clone())));

        if let Some((cors_path, cm)) = cors_entry {
            let mut nf_mws: Vec<StaticHeaderMw> = parsed_entries
                .iter()
                .filter(|(p, m)| {
                    (*p == "*" || *p == "/*")
                        && (!m.pre.is_empty()
                            || !m.post.is_empty()
                            || !m.post_delete.is_empty()
                            || !m.request_ids.is_empty())
                })
                .map(|(_, m)| StaticHeaderMw {
                    pre: m.pre.clone(),
                    post: m.post.clone(),
                    post_delete: m.post_delete.clone(),
                    request_ids: m
                        .request_ids
                        .iter()
                        .map(|r| RequestIdMw {
                            limit_length: r.limit_length,
                            header_name: r.header_name.clone(),
                        })
                        .collect(),
                    ..Default::default()
                })
                .collect();
            let dyn_co_prelude = if let CorsOrigin::Dynamic { expr_js, .. } = &cm.origin {
                let eval = expr_js.replace("__PYRIS_CORS_ORIGIN__", "__pyris_co_in");
                Some(format!(
                    "const __pyris_co_in = request.headers.get(\"origin\") || \"\"; const __pyris_co = {eval};"
                ))
            } else {
                None
            };
            nf_mws.push(StaticHeaderMw {
                cors: Some(cm),
                ..Default::default()
            });
            if let Some(raw_cors_nf_stmt) =
                build_inlined_return_stmt(&base_nf_res, &nf_mws, false, header_pool, None)
            {
                let cors_nf_stmt = if let Some(pre_co) = dyn_co_prelude {
                    format!("{{ {pre_co} {raw_cors_nf_stmt} }}")
                } else {
                    raw_cors_nf_stmt
                };
                if cors_path == "*" || cors_path == "/*" {
                    out.push_str(&format!("    {cors_nf_stmt}\n"));
                    emitted_unconditional_404 = true;
                } else if let Some(prefix) = cors_path.strip_suffix("/*") {
                    let prefix_slash = format!("{prefix}/");
                    out.push_str(&format!(
                        "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {cors_nf_stmt}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    if (pathname === {cors_path:?}) {cors_nf_stmt}\n"
                    ));
                }
            }
        }

        if !emitted_unconditional_404 {
            if let Some((lg_path, lg)) = scoped_logger {
                let (pre_stmt, lf_ref) = emit_logger_pre_stmt(&lg);
                let inner_ret = if let Some(expr) = global_404_ret_stmt
                    .strip_prefix("return ")
                    .and_then(|s| s.strip_suffix(';'))
                {
                    format!("const __lr = {expr};")
                } else {
                    format!("const __lr = (() => {{ {global_404_ret_stmt} }})();")
                };
                let body_blk = format!(
                    "{{ {pre_stmt} {inner_ret} __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env); return __lr; }}"
                );
                if let Some(prefix) = lg_path.strip_suffix("/*") {
                    let prefix_slash = format!("{prefix}/");
                    out.push_str(&format!(
                        "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {body_blk}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    if (pathname === {lg_path:?}) {body_blk}\n"
                    ));
                }
            }
            if let Some((tm_path, tm)) = scoped_timing {
                let (setup_opt, finish_opt) = emit_timing_setup_and_finish(&tm, false, "__tr");
                if let Some(finish) = finish_opt {
                    let setup_part = setup_opt.map(|s| format!("{s} ")).unwrap_or_default();
                    let inner_ret = if let Some(expr) = global_404_ret_stmt
                        .strip_prefix("return ")
                        .and_then(|s| s.strip_suffix(';'))
                    {
                        format!("const __tr = {expr};")
                    } else {
                        format!("const __tr = (() => {{ {global_404_ret_stmt} }})();")
                    };
                    let body_blk = format!("{{ {setup_part}{inner_ret} return {finish}; }}");
                    if let Some(prefix) = tm_path.strip_suffix("/*") {
                        let prefix_slash = format!("{prefix}/");
                        out.push_str(&format!(
                            "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {body_blk}\n"
                        ));
                    } else {
                        out.push_str(&format!(
                            "    if (pathname === {tm_path:?}) {body_blk}\n"
                        ));
                    }
                }
            }
            if let Some((cp_path, cp)) = scoped_compress {
                let enc_s = match &cp.encoding {
                    Some(e) => format!("{e:?}"),
                    None => "null".to_string(),
                };
                let thr = cp.threshold;
                let inner_expr = if let Some(expr) = global_404_ret_stmt
                    .strip_prefix("return ")
                    .and_then(|s| s.strip_suffix(';'))
                {
                    expr.to_string()
                } else {
                    format!("(() => {{ {global_404_ret_stmt} }})()")
                };
                let ret_call = format!("return __pyris_compress({inner_expr}, request, {enc_s}, {thr});");
                if let Some(prefix) = cp_path.strip_suffix("/*") {
                    let prefix_slash = format!("{prefix}/");
                    out.push_str(&format!(
                        "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {ret_call}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    if (pathname === {cp_path:?}) {ret_call}\n"
                    ));
                }
            }
            if let Some((ca_path, ca)) = scoped_cache {
                let (fn_name, ca_args) = format_cache_call_args(&ca);
                let next_fn = if let Some(expr) = global_404_ret_stmt
                    .strip_prefix("return ")
                    .and_then(|s| s.strip_suffix(';'))
                {
                    format!("() => {expr}")
                } else {
                    format!("() => {{ {global_404_ret_stmt} }}")
                };
                let ret_call =
                    format!("return {fn_name}(request, executionCtx, {ca_args}, {next_fn});");
                if let Some(prefix) = ca_path.strip_suffix("/*") {
                    let prefix_slash = format!("{prefix}/");
                    out.push_str(&format!(
                        "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {ret_call}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    if (pathname === {ca_path:?}) {ret_call}\n"
                    ));
                }
            }
            if let Some((rid_path, rid_stmt, rid_hdr)) = scoped_req_id {
                if let Some(hdr_key) = rid_hdr {
                    let mut scoped_mws = global_hdr_mws_for_404;
                    scoped_mws.push(StaticHeaderMw {
                        request_ids: vec![RequestIdMw {
                            limit_length: 0,
                            header_name: Some(hdr_key),
                        }],
                        ..Default::default()
                    });
                    if let Some(ret) =
                        build_inlined_return_stmt(&base_nf_res, &scoped_mws, false, header_pool, None)
                    {
                        let inner = ret
                            .strip_prefix("{ ")
                            .and_then(|s| s.strip_suffix(" }"))
                            .unwrap_or(&ret);
                        let body_blk = format!("{{ {rid_stmt} {inner} }}");
                        if let Some(prefix) = rid_path.strip_suffix("/*") {
                            let prefix_slash = format!("{prefix}/");
                            out.push_str(&format!(
                                "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {body_blk}\n"
                            ));
                        } else {
                            out.push_str(&format!(
                                "    if (pathname === {rid_path:?}) {body_blk}\n"
                            ));
                        }
                    }
                }
            }
        }

        let header_only_mws: Vec<&StaticHeaderMw> = parsed_entries
            .iter()
            .filter(|(_, m)| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
            .map(|(_, m)| m)
            .collect();
        let all_hdr_global = parsed_entries
            .iter()
            .filter(|(_, m)| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
            .all(|(p, _)| *p == "*" || *p == "/*");
        let make_bare_404_ret = |hp: &mut FusedHeaderPool| -> String {
            if app.not_found.is_none() {
                "return new Response(\"404 Not Found\", __NOT_FOUND_404);".to_string()
            } else {
                build_inlined_return_stmt(&base_nf_res, &[], false, hp, None).unwrap_or_else(|| {
                    "return new Response(\"404 Not Found\", __NOT_FOUND_404);".to_string()
                })
            }
        };

        let lang_cookie_entries: Vec<(String, LanguageDetectorMw)> = parsed_entries
            .iter()
            .flat_map(|(p, m)| {
                m.language_detectors
                    .iter()
                    .filter(|ld| ld.cache_cookie.is_some())
                    .map(move |ld| ((*p).to_string(), ld.clone()))
            })
            .collect();

        if !lang_cookie_entries.is_empty() && !emitted_unconditional_404 && global_req_id.is_none() && header_only_mws.is_empty() {
            out.push_str("    const __lr = new Response(\"404 Not Found\", __NOT_FOUND_404);\n");
            for (lp, ld) in &lang_cookie_entries {
                if let Some((prefix, suffix, needs_encode)) = &ld.cache_cookie {
                    let call = emit_language_detect_call(ld);
                    let val_expr = format_lang_cookie_expr(prefix, suffix, *needs_encode, "__ld");
                    let body = format!("{{ const __ld = {call}; if (__ld) __lr.headers.append(\"set-cookie\", {val_expr}); }}");
                    if lp == "*" || lp == "/*" {
                        out.push_str(&format!("    {body}\n"));
                    } else if let Some(pfx) = lp.strip_suffix("/*") {
                        let pfx_slash = format!("{pfx}/");
                        out.push_str(&format!(
                            "    if (pathname === {pfx:?} || pathname.startsWith({pfx_slash:?})) {body}\n"
                        ));
                    } else {
                        out.push_str(&format!("    if (pathname === {lp:?}) {body}\n"));
                    }
                }
            }
            out.push_str("    return __lr;\n");
        } else if emitted_unconditional_404 {
            // Already emitted global CORS 404 response
        } else if let Some((_, rid_hdr)) = global_req_id {
            let mut owned_hdr_mws: Vec<StaticHeaderMw> = parsed_entries
                .into_iter()
                .filter(|(_, m)| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
                .map(|(_, m)| m)
                .collect();
            if let Some(hdr_key) = rid_hdr {
                owned_hdr_mws.push(StaticHeaderMw {
                    request_ids: vec![RequestIdMw {
                        limit_length: 0,
                        header_name: Some(hdr_key),
                    }],
                    ..Default::default()
                });
                if let Some(ret) =
                    build_inlined_return_stmt(&base_nf_res, &owned_hdr_mws, false, header_pool, None)
                {
                    out.push_str(&format!("    {ret}\n"));
                }
            } else if owned_hdr_mws.is_empty() {
                let bare = make_bare_404_ret(header_pool);
                out.push_str(&format!("    {bare}\n"));
            } else if let Some(ret) =
                build_inlined_return_stmt(&base_nf_res, &owned_hdr_mws, false, header_pool, None)
            {
                out.push_str(&format!("    {ret}\n"));
            }
        } else if header_only_mws.is_empty() {
            let bare = make_bare_404_ret(header_pool);
            out.push_str(&format!("    {bare}\n"));
        } else {
            let owned_hdr_mws: Vec<StaticHeaderMw> = parsed_entries
                .into_iter()
                .filter(|(_, m)| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
                .map(|(_, m)| m)
                .collect();
            let ret = build_inlined_return_stmt(&base_nf_res, &owned_hdr_mws, false, header_pool, None)
                .unwrap_or_else(|| make_bare_404_ret(header_pool));
            if all_hdr_global {
                out.push_str(&format!("    {ret}\n"));
            } else {
                for mw in &sorted_mws {
                    if mw.path.raw == "*" || mw.path.raw == "/*" {
                        out.push_str(&format!("    {ret}\n"));
                        break;
                    } else if let Some(prefix) = mw.path.raw.strip_suffix("/*") {
                        let prefix_slash = format!("{prefix}/");
                        out.push_str(&format!(
                            "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {ret}\n"
                        ));
                    } else {
                        out.push_str(&format!(
                            "    if (pathname === {:?}) {ret}\n",
                            mw.path.raw
                        ));
                    }
                }
                let bare = make_bare_404_ret(header_pool);
                out.push_str(&format!("    {bare}\n"));
            }
        }
        if global_cache.is_some() {
            out.push_str("    });\n");
        } else if let Some(cp) = global_compress {
            let enc_s = match &cp.encoding {
                Some(e) => format!("{e:?}"),
                None => "null".to_string(),
            };
            out.push_str(&format!(
                "    }})();\n    return __pyris_compress(__cr, request, {enc_s}, {});\n",
                cp.threshold
            ));
        } else {
            match (global_timing, global_logger) {
                (Some((_, Some(finish))), Some((_, lf_ref))) => {
                    out.push_str(&format!(
                        "    }})();\n    const __lr = {finish};\n    __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);\n    return __lr;\n"
                    ));
                }
                (Some((_, Some(finish))), None) => {
                    out.push_str(&format!("    }})();\n    return {finish};\n"));
                }
                (None, Some((_, lf_ref))) => {
                    out.push_str(&format!(
                        "    }})();\n    __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);\n    return __lr;\n"
                    ));
                }
                _ => {}
            }
        }
    } else if emit_unified_404_middlewares(
        out,
        app,
        handler_code_map,
        &official_mw,
        jsx_ctx,
        header_pool,
        &async_catch,
        inlined_oe_for_throw,
    ) {
        // v1.1.0: Laminar unified Zero-Context 404 fusion (custom_post_steps, async cors/auth/csrf combos)
    } else {
        // Round 27: Dedicated Zero-Context OPTIONS CORS preflight fast path even when unrelated middlewares block full 404 fusion
        emit_options_preflight_fast_path(
            out,
            app,
            handler_code_map,
            &official_mw,
            jsx_ctx,
            header_pool,
        );
        if app.middlewares.iter().all(|m| m.path.raw == "*" || m.path.raw == "/*") {
            let idx = chain_pool.intern(&global_mw_ids);
            out.push_str(&format!(
                "    return __pyris_compose_head(__CH_{idx}, {nf_ctx_expr}{nf_head_suffix});\n"
            ));
        } else {
            let mut sorted_mws: Vec<_> = app.middlewares.iter().collect();
            sorted_mws.sort_by_key(|m| m.order);

            // Round 66 & 67: Selectively fuse disjoint scoped middlewares (and connected pure
            // sync-guard / SetVar-only groups) on 404 so an unrelated unfused middleware
            // (e.g. etag/serveStatic) does not block tree-shaking or Zero-Context 404.
            let disjoint_404_plan =
                find_disjoint_fusable_404_mws(app, handler_code_map, &official_mw, jsx_ctx);
            let mut global_static_404_mws: Vec<StaticHeaderMw> = Vec::new();
            if !disjoint_404_plan.is_empty() {
                for mw in &sorted_mws {
                    if mw.path.raw == "*" || mw.path.raw == "/*" {
                        for h in &mw.handlers {
                            if let Some(m) = handler_code_map
                                .get(&h.id)
                                .and_then(|mc| extract_static_header_middleware(mc, &official_mw))
                            {
                                global_static_404_mws.push(m);
                            }
                        }
                    }
                }
                let global_refs: Vec<&StaticHeaderMw> = global_static_404_mws.iter().collect();
                let nf_res = InlineResponse {
                    kind: InlineKind::Text,
                    body_expr: "\"404 Not Found\"".to_string(),
                    status: 404,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: false,
                    is_async: false,
                };
                for (mw_i, mw) in sorted_mws.iter().enumerate() {
                    if disjoint_404_plan.early_return_orders.contains(&mw.order) {
                        let mut chain_mws: Vec<StaticHeaderMw> = global_static_404_mws
                            .iter()
                            .map(|g| StaticHeaderMw {
                                pre: g.pre.clone(),
                                post: g.post.clone(),
                                post_delete: g.post_delete.clone(),
                                ..Default::default()
                            })
                            .collect();
                        for h in &mw.handlers {
                            if let Some(m) = handler_code_map
                                .get(&h.id)
                                .and_then(|mc| extract_static_header_middleware(mc, &official_mw))
                            {
                                chain_mws.push(m);
                            }
                        }
                        let mut mw_body = String::new();
                        if emit_inlined_response_with_mws(
                            &mut mw_body,
                            "",
                            &nf_res,
                            &chain_mws,
                            &[],
                            false,
                            None,
                            header_pool,
                            &async_catch,
                            None,
                        ) {
                            let trimmed = mw_body.trim();
                            let cond = if let Some(prefix) = mw.path.raw.strip_suffix("/*") {
                                let prefix_slash = format!("{prefix}/");
                                format!("pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})")
                            } else {
                                format!("pathname === {:?}", mw.path.raw)
                            };
                            if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                                || (trimmed.starts_with("return ") && trimmed.matches(';').count() == 1)
                            {
                                out.push_str(&format!("    if ({cond}) {trimmed}\n"));
                            } else {
                                out.push_str(&format!("    if ({cond}) {{ {trimmed} }}\n"));
                            }
                        }
                    } else if disjoint_404_plan.fallthrough_guard_orders.contains(&mw.order) {
                        // Round 67: Connected pure sync-guard / SetVar-only middlewares emit only
                        // their guards (SetVar-only emits nothing on 404).
                        let mut guards: Vec<String> = Vec::new();
                        let nf_prefix = format!("__pyris_nf{mw_i}_");
                        let ba_var = format!("__ba{mw_i}");
                        for h in &mw.handlers {
                            if let Some(mw_val) = handler_code_map
                                .get(&h.id)
                                .and_then(|mc| extract_static_header_middleware(mc, &official_mw))
                            {
                                emit_sync_404_guards(
                                    &mw_val,
                                    &global_refs,
                                    &nf_prefix,
                                    &ba_var,
                                    header_pool,
                                    &mut guards,
                                );
                            }
                        }
                        if !guards.is_empty() {
                            let guard_block = guards.join(" ");
                            let cond = if let Some(prefix) = mw.path.raw.strip_suffix("/*") {
                                let prefix_slash = format!("{prefix}/");
                                format!("pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})")
                            } else {
                                format!("pathname === {:?}", mw.path.raw)
                            };
                            out.push_str(&format!("    if ({cond}) {{ {guard_block} }}\n"));
                        }
                    }
                }
                // Round 68: Connected nested prefix chains with static headers + guards/SetVar.
                if !disjoint_404_plan.nested_chain_groups.is_empty() {
                    let global_headers = fuse_static_mws_headers(
                        &global_static_404_mws,
                        Some("text/plain; charset=UTF-8"),
                    );
                    for (group_idx, group_orders) in
                        disjoint_404_plan.nested_chain_groups.iter().enumerate()
                    {
                        let mut levels: Vec<(String, Vec<StaticHeaderMw>)> = Vec::new();
                        for &order in group_orders {
                            let Some(mw) = sorted_mws.iter().find(|m| m.order == order) else {
                                continue;
                            };
                            let mut extracted: Vec<StaticHeaderMw> = Vec::new();
                            for h in &mw.handlers {
                                if let Some(mw_val) = handler_code_map
                                    .get(&h.id)
                                    .and_then(|mc| extract_static_header_middleware(mc, &official_mw))
                                {
                                    extracted.push(mw_val);
                                }
                            }
                            if let Some((last_path, last_mws)) = levels.last_mut() {
                                if *last_path == mw.path.raw {
                                    last_mws.extend(extracted);
                                    continue;
                                }
                            }
                            levels.push((mw.path.raw.clone(), extracted));
                        }
                        if !levels.is_empty() {
                            if let Some(stmt) = emit_nested_404_level(
                                &levels,
                                0,
                                &global_static_404_mws,
                                &global_headers,
                                group_idx,
                                header_pool,
                            ) {
                                out.push_str(&format!("    {stmt}\n"));
                            }
                        }
                    }
                }
            }

            let remaining_mws: Vec<_> = sorted_mws
                .into_iter()
                .filter(|mw| !disjoint_404_plan.contains(mw.order))
                .collect();

            let mut leading_global_ids: Vec<String> = Vec::new();
            let mut split_idx = 0usize;
            for mw in &remaining_mws {
                if (mw.path.raw == "*" || mw.path.raw == "/*") && mw.except_paths.is_empty() {
                    for h in &mw.handlers {
                        leading_global_ids.push(h.id.clone());
                    }
                    split_idx += 1;
                } else {
                    break;
                }
            }
            let rest = &remaining_mws[split_idx..];

            let lazy_global_static_404 = !disjoint_404_plan.is_empty()
                && !leading_global_ids.is_empty()
                && app.not_found.is_none()
                && !has_dyn_ctx
                && !rest.iter().any(|m| m.path.raw == "*" || m.path.raw == "/*");

            // Round 66, 67, 69 & 70: Coalesced pairwise-disjoint or strictly nested prefix-chain
            // remaining scoped middlewares emit direct early-return __pyris_single / __pyris_compose2
            // / __CH_N calls (including with custom notFound and non-static global middlewares),
            // eliminating __nfMws array allocation and tree-shaking __pyris_compose_head.
            let mut coalesced_rest: Vec<(&str, Vec<String>)> = Vec::new();
            for mw in rest {
                let raw_path = mw.path.raw.as_str();
                if let Some((last_path, last_ids)) = coalesced_rest.last_mut() {
                    if *last_path == raw_path {
                        for h in &mw.handlers {
                            last_ids.push(h.id.clone());
                        }
                        continue;
                    }
                }
                coalesced_rest.push((
                    raw_path,
                    mw.handlers.iter().map(|h| h.id.clone()).collect(),
                ));
            }
            let all_rest_simple = !coalesced_rest.is_empty()
                && !has_dyn_ctx
                && rest.iter().all(|m| m.except_paths.is_empty())
                && coalesced_rest.iter().all(|(p, _)| {
                    *p != "*" && *p != "/*" && is_simple_static_mw_path(p)
                });
            let all_rest_disjoint = all_rest_simple
                && (0..coalesced_rest.len()).all(|i| {
                    ((i + 1)..coalesced_rest.len()).all(|j| {
                        !mw_paths_can_overlap(coalesced_rest[i].0, coalesced_rest[j].0)
                    })
                });
            let all_rest_nested_chain = all_rest_simple
                && coalesced_rest.len() >= 2
                && (0..coalesced_rest.len()).all(|i| {
                    ((i + 1)..coalesced_rest.len()).all(|j| {
                        super::analysis::is_nested_mw_path(
                            coalesced_rest[j].0,
                            coalesced_rest[i].0,
                        )
                    })
                });
            let emit_404_call = |chain_ids: &[String], chain_pool: &mut ChainPool| -> String {
                match chain_ids.len() {
                    0 => {
                        if app.not_found.is_some() {
                            format!("__pyris_not_found({nf_ctx_expr})")
                        } else {
                            "new Response(\"404 Not Found\", __NOT_FOUND_404)".to_string()
                        }
                    }
                    1 => format!(
                        "__pyris_compose2({}, __pyris_not_found, {nf_ctx_expr}{nf_head_suffix})",
                        chain_ids[0]
                    ),
                    2 => format!(
                        "__pyris_compose2({}, {}, {nf_ctx_expr}{nf_head_suffix})",
                        chain_ids[0], chain_ids[1]
                    ),
                    _ => {
                        let ch_idx = chain_pool.intern(chain_ids);
                        format!("__pyris_compose_head(__CH_{ch_idx}, {nf_ctx_expr}{nf_head_suffix})")
                    }
                }
            };
            if rest.is_empty() || all_rest_disjoint || all_rest_nested_chain {
                if rest.is_empty() {
                    // All non-global middlewares were fused via disjoint 404 plan.
                } else if all_rest_disjoint {
                    for (raw_path, h_ids) in &coalesced_rest {
                        let mut chain_ids = leading_global_ids.clone();
                        chain_ids.extend(h_ids.iter().cloned());
                        let cond = if let Some(prefix) = raw_path.strip_suffix("/*") {
                            let prefix_slash = format!("{prefix}/");
                            format!("pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})")
                        } else {
                            format!("pathname === {raw_path:?}")
                        };
                        let call = emit_404_call(&chain_ids, chain_pool);
                        out.push_str(&format!("    if ({cond}) return {call};\n"));
                    }
                } else {
                    // Strictly nested prefix chain: emit nested `if` blocks from outer to inner.
                    let mut acc_chains: Vec<Vec<String>> = Vec::with_capacity(coalesced_rest.len());
                    let mut cur = leading_global_ids.clone();
                    for (_, h_ids) in &coalesced_rest {
                        cur.extend(h_ids.iter().cloned());
                        acc_chains.push(cur.clone());
                    }
                    let mut nested_stmt = String::new();
                    for level in (0..coalesced_rest.len()).rev() {
                        let raw_path = coalesced_rest[level].0;
                        let cond = if let Some(prefix) = raw_path.strip_suffix("/*") {
                            let prefix_slash = format!("{prefix}/");
                            format!("pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})")
                        } else {
                            format!("pathname === {raw_path:?}")
                        };
                        let call = emit_404_call(&acc_chains[level], chain_pool);
                        if nested_stmt.is_empty() {
                            nested_stmt = format!("if ({cond}) return {call};");
                        } else {
                            nested_stmt = format!("if ({cond}) {{ {nested_stmt} return {call}; }}");
                        }
                    }
                    out.push_str(&format!("    {nested_stmt}\n"));
                }
                if lazy_global_static_404 {
                    let headers = fuse_static_mws_headers(
                        &global_static_404_mws,
                        Some("text/plain; charset=UTF-8"),
                    );
                    let global_404_hdr = if headers.is_empty() {
                        "__NOT_FOUND_404".to_string()
                    } else {
                        header_pool.intern(404, headers)
                    };
                    out.push_str(&format!(
                        "    return new Response(\"404 Not Found\", {global_404_hdr});\n"
                    ));
                } else {
                    let fallback = emit_404_call(&leading_global_ids, chain_pool);
                    out.push_str(&format!("    return {fallback};\n"));
                }
            } else {
                let always_non_null = !leading_global_ids.is_empty() && !lazy_global_static_404;
                if always_non_null {
                    out.push_str(&format!(
                        "    const __nfMws = [{}];\n",
                        leading_global_ids.join(", ")
                    ));
                } else {
                    out.push_str("    let __nfMws = null;\n");
                }
                let has_nf_params = rest.iter().any(|mw| {
                    !is_simple_static_mw_path(&mw.path.raw)
                        && parsed_path_to_js_regex_with_params(&mw.path)
                            .is_some_and(|(_, p)| !p.is_empty())
                });
                if has_nf_params {
                    out.push_str("    let __nfParams = null;\n");
                }
                let init_arr = if lazy_global_static_404 {
                    format!("[{}]", leading_global_ids.join(", "))
                } else {
                    "[]".to_string()
                };
                let mut idx = 0usize;
                while idx < rest.len() {
                    let mw_entry = rest[idx];
                    let raw_path = mw_entry.path.raw.as_str();
                    let except_paths = &mw_entry.except_paths;
                    let group_idx = idx;
                    let mut handler_ids: Vec<&str> = Vec::new();
                    while idx < rest.len()
                        && rest[idx].path.raw.as_str() == raw_path
                        && rest[idx].except_paths == *except_paths
                    {
                        for h in &rest[idx].handlers {
                            handler_ids.push(h.id.as_str());
                        }
                        idx += 1;
                    }
                    let args = handler_ids.join(", ");
                    let push_stmt = if always_non_null {
                        format!("__nfMws.push({args});")
                    } else {
                        format!("(__nfMws ??= {init_arr}).push({args});")
                    };
                    let except_guard = if except_paths.is_empty() {
                        None
                    } else {
                        let tests: Vec<String> = except_paths
                            .iter()
                            .map(emit_mw_path_test_expr)
                            .collect();
                        Some(format!("!({})", tests.join(" || ")))
                    };
                    if raw_path == "*" || raw_path == "/*" {
                        if let Some(eg) = except_guard {
                            out.push_str(&format!("    if ({eg}) {{ {push_stmt} }}\n"));
                        } else {
                            out.push_str(&format!("    {push_stmt}\n"));
                        }
                    } else if is_simple_static_mw_path(raw_path) {
                        let base_cond = if let Some(prefix) = raw_path.strip_suffix("/*") {
                            let prefix_slash = format!("{prefix}/");
                            format!("pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})")
                        } else {
                            format!("pathname === {raw_path:?}")
                        };
                        let cond = match except_guard {
                            Some(eg) => format!("({base_cond}) && {eg}"),
                            None => base_cond,
                        };
                        out.push_str(&format!("    if ({cond}) {{ {push_stmt} }}\n"));
                    } else if let Some((re, params)) =
                        parsed_path_to_js_regex_with_params(&mw_entry.path)
                    {
                        if params.is_empty() {
                            let base_cond = format!("/{re}/.test(pathname)");
                            let cond = match except_guard {
                                Some(eg) => format!("{base_cond} && {eg}"),
                                None => base_cond,
                            };
                            out.push_str(&format!("    if ({cond}) {{ {push_stmt} }}\n"));
                        } else {
                            let m_var = format!("__nfm{group_idx}");
                            out.push_str(&format!(
                                "    const {m_var} = /{re}/.exec(pathname);\n"
                            ));
                            let cond = match except_guard {
                                Some(eg) => format!("{m_var} && {eg}"),
                                None => m_var.clone(),
                            };
                            let mut set_params = String::from("(__nfParams ??= {});");
                            for (pi, pname) in params.iter().enumerate() {
                                let cap_idx = pi + 1;
                                set_params.push_str(&format!(
                                    " if ({m_var}[{cap_idx}] !== undefined) __nfParams[{pname:?}] = {m_var}[{cap_idx}];"
                                ));
                            }
                            out.push_str(&format!(
                                "    if ({cond}) {{ {set_params} {push_stmt} }}\n"
                            ));
                        }
                    } else {
                        let base_cond = format!("pathname === {raw_path:?}");
                        let cond = match except_guard {
                            Some(eg) => format!("{base_cond} && {eg}"),
                            None => base_cond,
                        };
                        out.push_str(&format!("    if ({cond}) {{ {push_stmt} }}\n"));
                    }
                }
                let nf_ctx_final = if has_nf_params {
                    if has_dyn_ctx {
                        out.push_str("    if (__nfParams) __dynC._p = __nfParams;\n");
                        "__dynC".to_string()
                    } else {
                        "new __PyrisContext(request, pathname, env, executionCtx, \"\", __nfParams)"
                            .to_string()
                    }
                } else {
                    nf_ctx_expr.to_string()
                };
                if app.not_found.is_none() {
                    if always_non_null {
                        out.push_str(&format!(
                            "    return __pyris_compose_head(__nfMws, {nf_ctx_final}{nf_head_suffix});\n"
                        ));
                    } else if lazy_global_static_404 {
                        let headers = fuse_static_mws_headers(
                            &global_static_404_mws,
                            Some("text/plain; charset=UTF-8"),
                        );
                        let global_404_hdr = if headers.is_empty() {
                            "__NOT_FOUND_404".to_string()
                        } else {
                            header_pool.intern(404, headers)
                        };
                        out.push_str(&format!(
                            "    return __nfMws === null ? new Response(\"404 Not Found\", {global_404_hdr}) : __pyris_compose_head(__nfMws, {nf_ctx_final}{nf_head_suffix});\n"
                        ));
                    } else {
                        out.push_str(&format!(
                            "    return __nfMws === null ? new Response(\"404 Not Found\", __NOT_FOUND_404) : __pyris_compose_head(__nfMws, {nf_ctx_final}{nf_head_suffix});\n"
                        ));
                    }
                } else if always_non_null {
                    out.push_str(&format!(
                        "    return __pyris_compose_head(__nfMws, {nf_ctx_final}{nf_head_suffix});\n"
                    ));
                } else if has_dyn_ctx {
                    out.push_str(&format!(
                        "    return __nfMws === null ? __pyris_not_found(__dynC) : __pyris_compose_head(__nfMws, __dynC{nf_head_suffix});\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    const __nfC = {nf_ctx_final};\n"
                    ));
                    out.push_str(&format!(
                        "    return __nfMws === null ? __pyris_not_found(__nfC) : __pyris_compose_head(__nfMws, __nfC{nf_head_suffix});\n"
                    ));
                }
            }
        }
    }

    if features.needs_fetch_try {
        out.push_str("  } catch (err) {\n");
        if let Some(ref stmt) = custom_oe_stmt {
            out.push_str(&format!("    {stmt}\n"));
        } else if features.needs_context && app.on_error.is_some() {
            out.push_str("    return __pyris_on_error(err, new __PyrisContext(request, pathname, env, executionCtx));\n");
        } else {
            out.push_str("    return __pyris_err(err);\n");
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");

    // Post-codegen soundness check: if any merged/fused route or custom middleware
    // emitted a `__queryStart` reference (e.g. merged same-path `next()` chains),
    // upgrade the `let __q;` header to `const __queryStart = ...;` so it can never
    // throw `ReferenceError: __queryStart is not defined`.
    if !emitted_query_start && out[query_hdr_end..].contains("__queryStart") {
        let replacement = format!(
            "  const __queryStart = __pathStart === -1 ? -1 : __url.indexOf(\"?\", __pathStart);\n  {path_decl} pathname = __pathStart === -1 || __pathStart + 1 === __url.length ? \"/\" : (__queryStart === -1 ? __url.slice(__pathStart) : __url.slice(__pathStart, __queryStart));\n"
        );
        out.replace_range(query_hdr_start..query_hdr_end, &replacement);
    }

    // Round 57: Hoist pure single-return custom Zero-Context onError into const __pyris_err = (err) => ...
    // when the identical catch statement appears at 2+ catch sites (outer catch + async route catches).
    if let Some(ref stmt) = custom_oe_stmt {
        if let Some(expr) = stmt.strip_prefix("return ").and_then(|r| r.strip_suffix(";")) {
            let pure_in_err = !crate::jsx_aot::contains_ident(expr, "request")
                && !crate::jsx_aot::contains_ident(expr, "pathname")
                && !crate::jsx_aot::contains_ident(expr, "env")
                && !crate::jsx_aot::contains_ident(expr, "executionCtx")
                && !crate::jsx_aot::contains_ident(expr, "__url")
                && !crate::jsx_aot::contains_ident(expr, "__queryStart")
                && !crate::jsx_aot::contains_ident(expr, "method");
            if pure_in_err && out.matches(stmt.as_str()).count() >= 2 {
                *out = out.replace(stmt.as_str(), "return __pyris_err(err);");
                return Some(expr.to_string());
            }
        }
    }
    None
}

fn emit_custom_post_steps_js(
    steps: &[CustomPostStep],
    mw_prefix: &str,
    res_var: &str,
) -> String {
    let mut parts = Vec::with_capacity(steps.len());
    for step in steps {
        match step {
            CustomPostStep::LocalConst { ident, expr } => {
                let lid = ident.replace("__PYRIS_MW_", mw_prefix);
                let lexpr = expr
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                parts.push(format!("const {lid} = {lexpr};"));
            }
            CustomPostStep::SetHeader {
                key_expr,
                val_expr,
                append,
            } => {
                let k = key_expr
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let v = val_expr
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let app_js = if *append { "true" } else { "false" };
                parts.push(format!("{res_var} = __pyris_res_hdr({res_var}, {k}, {v}, {app_js});"));
            }
            CustomPostStep::Stmt(st) => {
                let s = st
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                parts.push(s);
            }
            CustomPostStep::If {
                cond,
                then_steps,
                else_steps,
            } => {
                let c = cond
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let tb = emit_custom_post_steps_js(then_steps, mw_prefix, res_var);
                if else_steps.is_empty() {
                    parts.push(format!("if ({c}) {{ {tb} }}"));
                } else {
                    let eb = emit_custom_post_steps_js(else_steps, mw_prefix, res_var);
                    parts.push(format!("if ({c}) {{ {tb} }} else {{ {eb} }}"));
                }
            }
        }
    }
    parts.join(" ")
}

fn prepare_mws_for_404(
    static_mws: &mut [StaticHeaderMw],
    base_nf_res: &InlineResponse,
) -> Option<InlineResponse> {
    if static_mws.iter().filter(|m| m.cors.is_some()).count() > 1 {
        return None;
    }
    let mut request_id_count = 0usize;
    let mut promoted_vars: Vec<(String, String)> = Vec::new();
    let mut var_idx = 0usize;
    for (mw_idx, mw) in static_mws.iter_mut().enumerate() {
        for _ in &mw.request_ids {
            request_id_count += 1;
            promoted_vars.push(("requestId".to_string(), "__pyris_req_id".to_string()));
        }
        for _ in &mw.language_detectors {
            promoted_vars.push(("language".to_string(), "__pyris_lang".to_string()));
        }
        for (ji, _) in mw.jwt_auths.iter().enumerate() {
            let var_name = if mw.jwt_auths.len() == 1 {
                format!("__pyris_jwt_{mw_idx}")
            } else {
                format!("__pyris_jwt_{mw_idx}_{ji}")
            };
            promoted_vars.push(("jwtPayload".to_string(), var_name));
        }
        let mw_prefix = format!("__pyris_m{mw_idx}_");
        let mut mw_const_strings: HashMap<String, String> = HashMap::new();
        let mut mw_local_consts: HashSet<String> = HashSet::new();
        if let Some(CorsOrigin::Dynamic { expr_js, .. }) = mw.cors.as_mut().map(|c| &mut c.origin) {
            *expr_js = resolve_mw_var_placeholders(expr_js, &promoted_vars, &[]);
        }
        for cg in &mut mw.csrf_guards {
            if let Some(cb) = &mut cg.origin_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, &[]);
            }
            if let Some(cb) = &mut cg.sec_fetch_site_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, &[]);
            }
        }
        for (_, expr) in &mut mw.pre_dyn {
            *expr = resolve_mw_var_placeholders(expr, &promoted_vars, &[])
                .replace("__PYRIS_MW_", &mw_prefix);
        }
        for step in &mut mw.custom_steps {
            match step {
                CustomMwStep::LocalConst { ident, expr } => {
                    *expr = resolve_mw_var_placeholders(expr, &promoted_vars, &[]);
                    mw_local_consts.insert(ident.clone());
                    if let Some(lit) = super::json_aot::extract_js_string_literal(expr) {
                        mw_const_strings.insert(ident.clone(), lit);
                    }
                }
                CustomMwStep::Guard { cond, res, .. } => {
                    *cond = resolve_mw_var_placeholders(cond, &promoted_vars, &[]);
                    resolve_mw_var_placeholders_in_response(res, &promoted_vars, &[]);
                    if let Some((id, lit)) = super::json_aot::extract_guarded_string_eq(cond) {
                        mw_const_strings.insert(id, lit);
                    }
                }
                CustomMwStep::SetVar { key, expr } => {
                    *expr = resolve_mw_var_placeholders(expr, &promoted_vars, &[]);
                    let trimmed = expr.trim();
                    if let Some(lit) = mw_const_strings
                        .get(trimmed)
                        .cloned()
                        .or_else(|| super::json_aot::extract_js_string_literal(expr))
                    {
                        promoted_vars.push((key.clone(), format!("{lit:?}")));
                    } else if mw_local_consts.contains(trimmed) {
                        let aliased = trimmed.replace("__PYRIS_MW_", &mw_prefix);
                        promoted_vars.push((key.clone(), aliased));
                    } else {
                        let var_name = format!("__pyris_var_{var_idx}");
                        promoted_vars.push((key.clone(), var_name));
                        var_idx += 1;
                    }
                }
                CustomMwStep::Stmt(s) => {
                    *s = resolve_mw_var_placeholders(s, &promoted_vars, &[]);
                }
            }
        }
        for cps in &mut mw.custom_post_steps {
            cps.resolve_placeholders(&promoted_vars, &[]);
        }
    }
    if request_id_count > 1
        || static_mws.iter().map(|m| m.loggers.len()).sum::<usize>() > 1
        || static_mws.iter().map(|m| m.timings.len()).sum::<usize>() > 1
        || static_mws.iter().map(|m| m.etags.len()).sum::<usize>() > 1
        || static_mws.iter().map(|m| m.compresses.len()).sum::<usize>() > 1
        || static_mws.iter().map(|m| m.pretty_jsons.len()).sum::<usize>() > 1
        || static_mws.iter().map(|m| m.language_detectors.len()).sum::<usize>() > 1
    {
        return None;
    }
    let mw_is_async = |m: &StaticHeaderMw| {
        m.custom_steps_is_async
            || m.cors.as_ref().is_some_and(|c| c.origin.is_async())
            || m.csrf_guards.iter().any(|cg| cg.is_async())
            || !m.body_limits.is_empty()
            || !m.jwt_auths.is_empty()
    };
    let lg_pos = static_mws.iter().position(|m| !m.loggers.is_empty());
    let tm_pos = static_mws.iter().position(|m| !m.timings.is_empty());
    let et_pos = static_mws.iter().position(|m| !m.etags.is_empty());
    let cp_pos = static_mws.iter().position(|m| !m.compresses.is_empty());
    let pj_pos = static_mws.iter().position(|m| !m.pretty_jsons.is_empty());
    for pos in [lg_pos, tm_pos, et_pos, cp_pos, pj_pos].into_iter().flatten() {
        if static_mws[..pos].iter().any(mw_is_async) {
            return None;
        }
    }
    let post_positions: Vec<usize> = [lg_pos, tm_pos, et_pos, cp_pos, pj_pos]
        .into_iter()
        .flatten()
        .collect();
    if post_positions.len() >= 2 {
        let lo = *post_positions.iter().min().unwrap();
        let hi = *post_positions.iter().max().unwrap();
        if static_mws[lo + 1..hi].iter().any(|m| {
            m.cors.is_some()
                || !m.bearer_tokens.is_empty()
                || !m.basic_auths.is_empty()
                || !m.csrf_guards.is_empty()
                || !m.ip_restrictions.is_empty()
                || !m.some_guards.is_empty()
                || !m.custom_steps.is_empty()
                || !m.body_limits.is_empty()
                || !m.jwt_auths.is_empty()
        }) {
            return None;
        }
    }

    let mut nf_res = base_nf_res.clone();
    if static_mws.iter().any(|m| !m.pre_dyn.is_empty()) {
        let mut combined_pre_dyn: Vec<(String, String, bool)> = Vec::new();
        for (mw_i, mw) in static_mws.iter().enumerate() {
            for (k, v_expr) in &mw.pre_dyn {
                if k != "set-cookie" {
                    let overridden = static_mws[mw_i + 1..].iter().any(|later| {
                        later.pre.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                            || later.pre_dyn.iter().any(|(dk, _)| dk == k)
                    }) || static_mws.iter().any(|any_mw| {
                        any_mw.post.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                            || any_mw.post_delete.iter().any(|dk| dk.eq_ignore_ascii_case(k))
                    });
                    if overridden {
                        continue;
                    }
                }
                combined_pre_dyn.push((k.clone(), v_expr.clone(), k == "set-cookie"));
            }
        }
        if !combined_pre_dyn.is_empty() {
            combined_pre_dyn.append(&mut nf_res.dyn_headers);
            nf_res.dyn_headers = combined_pre_dyn;
        }
    }
    if static_mws.iter().any(|m| {
        !m.jwt_auths.is_empty()
            || !m.body_limits.is_empty()
            || m.custom_steps_is_async
            || m.custom_post_is_async
            || m.cors.as_ref().is_some_and(|c| c.origin.is_async())
            || m.csrf_guards.iter().any(|cg| cg.is_async())
    }) {
        nf_res.is_async = true;
    }
    Some(nf_res)
}

pub(super) fn can_emit_unified_404_middlewares(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
) -> bool {
    let mut scratch = String::new();
    let mut dummy_pool = FusedHeaderPool::default();
    let inlined_oe = can_inline_on_error(app, jsx_ctx);
    let inlined_oe_for_throw = inlined_oe.as_ref().filter(|oe| oe.steps.is_empty());
    emit_unified_404_middlewares(
        &mut scratch,
        app,
        handler_code_map,
        official_mw,
        jsx_ctx,
        &mut dummy_pool,
        "return __pyris_err(err);",
        inlined_oe_for_throw,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_unified_404_middlewares(
    out: &mut String,
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
    header_pool: &mut FusedHeaderPool,
    async_catch: &str,
    inlined_on_error: Option<&InlineResponse>,
) -> bool {
    if !app.dynamic_stmts.is_empty() || app.middlewares.is_empty() {
        return false;
    }
    let base_nf_res = if app.not_found.is_some() {
        let Some(nf) = can_inline_not_found_body(app, jsx_ctx) else {
            return false;
        };
        nf
    } else {
        InlineResponse {
            kind: InlineKind::Text,
            body_expr: "\"404 Not Found\"".to_string(),
            status: 404,
            status_expr: None,
            extra_headers: Vec::new(),
            dyn_headers: Vec::new(),
            preamble: Vec::new(),
            steps: Vec::new(),
            has_user_call: false,
            is_async: false,
        }
    };

    let mut sorted_mws: Vec<_> = app.middlewares.iter().collect();
    sorted_mws.sort_by_key(|m| m.order);

    let mut parsed_entries: Vec<(&str, StaticHeaderMw)> = Vec::new();
    let mut scopes: Vec<&str> = Vec::new();
    for mw in &sorted_mws {
        if !mw.except_paths.is_empty()
            || mw.handlers.is_empty()
            || !is_simple_static_mw_path(&mw.path.raw)
        {
            return false;
        }
        if mw.path.raw != "*" && mw.path.raw != "/*" {
            scopes.push(mw.path.raw.as_str());
        }
        for h in &mw.handlers {
            let Some(mc) = handler_code_map.get(&h.id) else {
                return false;
            };
            if let Some(m) = extract_static_header_middleware(mc, official_mw) {
                if !m.z_validators.is_empty()
                    || !m.hono_validators.is_empty()
                    || !m.caches.is_empty()
                    || !m.mounts.is_empty()
                    || !m.trailing_slashes.is_empty()
                    || m.has_method_not_allowed
                    || !m.method_overrides.is_empty()
                    || (!m.etags.is_empty() && app.not_found.is_some())
                    || (!m.pretty_jsons.is_empty() && app.not_found.is_some())
                    || (!m.language_detectors.is_empty() && app.not_found.is_some())
                {
                    return false;
                }
                parsed_entries.push((mw.path.raw.as_str(), m));
            } else if jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some() {
                // Renderer-only middleware is a no-op on 404
            } else {
                return false;
            }
        }
    }

    scopes.sort_by(|a, b| {
        let a_base = a.strip_suffix("/*").unwrap_or(a);
        let b_base = b.strip_suffix("/*").unwrap_or(b);
        b_base
            .len()
            .cmp(&a_base.len())
            .then_with(|| a.ends_with("/*").cmp(&b.ends_with("/*")))
            .then_with(|| a.cmp(b))
    });
    scopes.dedup();

    let mut staged_out = String::new();
    let mut staged_pool = FusedHeaderPool {
        entries: header_pool.entries.clone(),
    };

    for sc in &scopes {
        let mut chain_mws: Vec<StaticHeaderMw> = parsed_entries
            .iter()
            .filter(|(p, _)| mw_path_covers(p, sc))
            .map(|(_, m)| m.clone())
            .collect();
        let Some(nf_res) = prepare_mws_for_404(&mut chain_mws, &base_nf_res) else {
            return false;
        };
        let mut branch_buf = String::new();
        if !emit_inlined_response_with_mws(
            &mut branch_buf,
            "",
            &nf_res,
            &chain_mws,
            &[],
            false,
            None,
            &mut staged_pool,
            async_catch,
            inlined_on_error,
        ) {
            return false;
        }
        let trimmed = branch_buf.trim();
        let cond = if let Some(prefix) = sc.strip_suffix("/*") {
            let prefix_slash = format!("{prefix}/");
            format!("pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})")
        } else {
            format!("pathname === {sc:?}")
        };
        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with("return ") && trimmed.matches(';').count() == 1)
        {
            staged_out.push_str(&format!("    if ({cond}) {trimmed}\n"));
        } else {
            staged_out.push_str(&format!("    if ({cond}) {{ {trimmed} }}\n"));
        }
    }

    let mut global_mws: Vec<StaticHeaderMw> = parsed_entries
        .iter()
        .filter(|(p, _)| *p == "*" || *p == "/*")
        .map(|(_, m)| m.clone())
        .collect();
    let Some(global_nf_res) = prepare_mws_for_404(&mut global_mws, &base_nf_res) else {
        return false;
    };
    if !emit_inlined_response_with_mws(
        &mut staged_out,
        "    ",
        &global_nf_res,
        &global_mws,
        &[],
        false,
        None,
        &mut staged_pool,
        async_catch,
        inlined_on_error,
    ) {
        return false;
    }

    *header_pool = staged_pool;
    out.push_str(&staged_out);
    true
}
