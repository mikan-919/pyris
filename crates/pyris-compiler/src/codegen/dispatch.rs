//! Route dispatch codegen: static O(1) switch tables, Segment Trie emission, and `fetch()` assembly.

use std::collections::{BTreeMap, HashMap};

use crate::ir::{AppIR, HttpMethod, RouteEntry};
use crate::jsx_aot::JsxContext;
use crate::trie::{TrieNode, TrieRoute, emit_trie};

use super::{
    ChainPool, FusedHeaderPool, build_route_chain, group_same_pattern_dynamic,
    normalized_static_key,
};
use super::analysis::{
    RuntimeFeatures, can_fuse_404_middlewares, can_inline_not_found, can_inline_not_found_body,
    can_inline_not_found_for_explicit_call, can_inline_on_error, find_disjoint_fusable_404_mws,
};
use super::dispatch_chain::{build_ctx_ctor, emit_chain_return};
pub(super) use super::dispatch_chain::try_inline_chain;
use super::dispatch_cors::{emit_cors_preflight_guard, emit_options_preflight_fast_path};
use super::dispatch_guards::{
    emit_csrf_guard_js_with_ret, emit_custom_control_step_js, emit_ip_restriction_guard_js, emit_jwt_guard_parts,
    emit_method_override_guard_parts, emit_mount_guard_js, emit_plain_text_status_hdr,
    emit_request_id_stmt, emit_some_guard_js, emit_some_guard_js_with_jwt,
    emit_trailing_slash_guard_js, mount_strip_len,
};
pub(super) use super::dispatch_return::emit_custom_guard_return;
use super::dispatch_return::{
    build_inlined_return_stmt, emit_language_detect_call, format_lang_cookie_expr,
};
use super::dispatch_not_found::{
    emit_nested_404_level, emit_sync_404_guards, emit_unified_404_middlewares,
};
use super::inliner::{InlineKind, InlineResponse};
use super::middleware_fusion::{
    CacheMw, CompressMw, CorsMw, CorsOrigin, CustomMwStep, LanguageDetectorMw, LoggerMw,
    OfficialMwBindings, RequestIdMw, SomeBranch, StaticHeaderMw, TimingMw,
    collect_official_mw_bindings, extract_static_header_middleware, fuse_static_mws_headers,
};

pub(super) use super::dispatch_helpers::{
    append_vary_header, can_aot_method_not_allowed, can_inline_header_const_into_next_guard,
    emit_fast_decode, inlined_uses_timing_metrics, is_simple_static_mw_path, mw_path_covers,
    mw_paths_can_overlap, strip_header_nullish_undef, try_rewrite_validator_static_access,
};
use super::dispatch_helpers::{
    emit_logger_pre_stmt, emit_mw_path_test_expr, emit_timing_setup_and_finish,
    format_cache_call_args, parsed_path_to_js_regex, parsed_path_to_js_regex_with_params,
};
use super::dispatch_inlined::emit_inlined_response_with_mws;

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
    let mut official_mw = collect_official_mw_bindings(app);
    let inlined_oe_opt = can_inline_on_error(app, jsx_ctx);
    let inlined_oe_for_throw = inlined_oe_opt.as_ref();
    let inlined_nf_for_call = can_inline_not_found_for_explicit_call(app, jsx_ctx);
    official_mw.inlined_not_found = inlined_nf_for_call.clone();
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
            emit_inlined_response_with_mws(out, "    ", &nf_inlined, &[], &[], has_get && !has_head, None, header_pool, "", None);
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

        let global_logger: Option<(String, String, bool)> = parsed_entries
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
        if let Some((pre_stmt, _, _)) = &global_logger {
            out.push_str(&format!("    {pre_stmt}\n"));
        }
        if let Some((Some(setup), _)) = &global_timing {
            out.push_str(&format!("    {setup}\n"));
        }
        if let Some(ca) = &global_cache {
            if ca.skip_cond.is_some() {
                out.push_str("    const __pyris_ca_fn = () => {\n");
            } else {
                let (fn_name, ca_args) = format_cache_call_args(ca);
                out.push_str(&format!(
                    "    return {fn_name}(request, executionCtx, {ca_args}, () => {{\n"
                ));
            }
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

        let global_req_id: Option<(String, RequestIdMw)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p == "*" || *p == "/*")
            .find_map(|(_, m)| {
                m.request_ids
                    .first()
                    .map(|rid| (emit_request_id_stmt(rid), rid.clone()))
            });
        let scoped_req_id: Option<(&str, String, RequestIdMw)> = parsed_entries
            .iter()
            .filter(|(p, _)| *p != "*" && *p != "/*")
            .find_map(|(p, m)| {
                m.request_ids
                    .first()
                    .map(|rid| (*p, emit_request_id_stmt(rid), rid.clone()))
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
                let has_custom_skip = mw_val.custom_steps_skip_cond.is_some();
                if has_custom_skip && mw_val.custom_steps_is_async {
                    entered_async_nf = true;
                }
                let mut custom_skip_stmts: Vec<String> = Vec::new();
                let skip_all_setvars = vec![true; mw_val.custom_steps.len()];
                let mut pending_inline_header: Option<(String, String)> = None;
                for (step_idx, step) in mw_val.custom_steps.iter().enumerate() {
                    if !has_custom_skip
                        && mw_val.custom_steps_is_async
                        && mw_val
                            .custom_steps_first_async_idx
                            .is_some_and(|first| step_idx >= first)
                    {
                        entered_async_nf = true;
                    }
                    let target = if has_custom_skip {
                        &mut custom_skip_stmts
                    } else if entered_async_nf {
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
                        CustomMwStep::DestructDecl {
                            is_const,
                            pattern_js,
                            expr,
                            ..
                        } => {
                            let kw = if *is_const { "const" } else { "let" };
                            let pat = pattern_js.replace("__PYRIS_MW_", &nf_prefix);
                            let val = expr.replace("__PYRIS_MW_", &nf_prefix);
                            target.push(format!("{kw} {pat} = {val};"));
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
                        CustomMwStep::If { hoisted_vars, .. }
                        | CustomMwStep::Try { hoisted_vars, .. }
                        | CustomMwStep::Switch { hoisted_vars, .. }
                        | CustomMwStep::Loop { hoisted_vars, .. } => {
                            for (_, var_name, prev_opt) in hoisted_vars {
                                let decl = match prev_opt {
                                    Some(prev_expr) => format!("let {var_name} = {prev_expr};"),
                                    None => format!("let {var_name};"),
                                };
                                target.push(decl);
                            }
                            if let Some(ctrl_js) = emit_custom_control_step_js(
                                step,
                                hoisted_vars,
                                None,
                                &outer_global,
                                header_pool,
                                &nf_prefix,
                                false,
                            ) {
                                target.push(ctrl_js);
                            }
                        }
                    }
                }
                if let Some(skip_cond) = &mw_val.custom_steps_skip_cond {
                    if !custom_skip_stmts.is_empty() {
                        let target = if entered_async_nf {
                            &mut async_guards
                        } else {
                            &mut sync_guards
                        };
                        let skip_js = skip_cond.replace("__PYRIS_MW_", &nf_prefix);
                        target.push(format!(
                            "if (!(({skip_js}) === true)) {{ {} }}",
                            custom_skip_stmts.join(" ")
                        ));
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
                if branches.iter().any(SomeBranch::has_async) {
                    let sg_js = emit_some_guard_js_with_jwt(
                        branches,
                        &outer_global,
                        header_pool,
                        i * 16 + si,
                        None,
                        &mw_val.some_guard_vars,
                        true,
                    );
                    guards.push(format!(
                        "return (async () => {{ try {{ {sg_js} {global_404_ret_stmt} }} catch (err) {{ {async_catch} }} }})();"
                    ));
                } else {
                    guards.push(emit_some_guard_js(
                        branches,
                        &outer_global,
                        header_pool,
                        i * 16 + si,
                    ));
                }
            }
            for (mi, mo) in mw_val.method_overrides.iter().enumerate() {
                let (sync_js, async_js) =
                    emit_method_override_guard_parts(mo, i * 16 + mi, false);
                if let Some(js) = sync_js {
                    guards.push(js);
                }
                if let Some(js) = async_js {
                    let outer_cond = if let Some(cond) = &mo.skip_cond {
                        format!("method !== \"GET\" && !(({cond}) === true)")
                    } else {
                        "method !== \"GET\"".to_string()
                    };
                    guards.push(format!(
                        "if ({outer_cond}) {{ const __mct_nf{i}_{mi} = request.headers.get(\"content-type\"); if (__mct_nf{i}_{mi} && (__mct_nf{i}_{mi}.startsWith(\"multipart/form-data\") || __mct_nf{i}_{mi}.startsWith(\"application/x-www-form-urlencoded\"))) return (async () => {{ try {{ {js} {global_404_ret_stmt} }} catch (err) {{ {async_catch} }} }})(); }}"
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
                let hdr_413 = emit_plain_text_status_hdr(413, &outer_global, header_pool);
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
                        request_ids: om.request_ids.clone(),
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

        let cors_entries: Vec<(&str, CorsMw)> = parsed_entries
            .iter()
            .filter_map(|(p, m)| m.cors.as_ref().map(|c| (*p, c.clone())))
            .collect();

        for (cors_path, cm) in cors_entries {
            if emitted_unconditional_404 {
                break;
            }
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
                    request_ids: m.request_ids.clone(),
                    ..Default::default()
                })
                .collect();
            let mut prelude_parts: Vec<String> = Vec::new();
            if let Some(cond) = &cm.skip_cond {
                prelude_parts.push(format!("const __pyris_cors_skip = (({cond}) === true);"));
            }
            if let CorsOrigin::Dynamic { expr_js, .. } = &cm.origin {
                let eval = expr_js.replace("__PYRIS_CORS_ORIGIN__", "__pyris_co_in");
                if cm.skip_cond.is_some() {
                    prelude_parts.push(format!(
                        "let __pyris_co = \"\"; if (!__pyris_cors_skip) {{ const __pyris_co_in = request.headers.get(\"origin\") || \"\"; __pyris_co = {eval}; }}"
                    ));
                } else {
                    prelude_parts.push(format!(
                        "const __pyris_co_in = request.headers.get(\"origin\") || \"\"; const __pyris_co = {eval};"
                    ));
                }
            }
            nf_mws.push(StaticHeaderMw {
                cors: Some(cm),
                ..Default::default()
            });
            if let Some(raw_cors_nf_stmt) =
                build_inlined_return_stmt(&base_nf_res, &nf_mws, false, header_pool, None)
            {
                let cors_nf_stmt = if !prelude_parts.is_empty() {
                    format!("{{ {} {raw_cors_nf_stmt} }}", prelude_parts.join(" "))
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
                let (pre_stmt, lf_ref, has_skip) = emit_logger_pre_stmt(&lg);
                let inner_ret = if let Some(expr) = global_404_ret_stmt
                    .strip_prefix("return ")
                    .and_then(|s| s.strip_suffix(';'))
                {
                    format!("const __lr = {expr};")
                } else {
                    format!("const __lr = (() => {{ {global_404_ret_stmt} }})();")
                };
                let log_end = if has_skip {
                    format!("if (!__lskip) __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);")
                } else {
                    format!("__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);")
                };
                let body_blk = format!("{{ {pre_stmt} {inner_ret} {log_end} return __lr; }}");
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
                let ret_call = if let Some(cond) = &cp.skip_cond {
                    format!(
                        "{{ const __cr = {inner_expr}; return ({cond}) === true ? __cr : __pyris_compress(__cr, request, {enc_s}, {thr}); }}"
                    )
                } else {
                    format!("return __pyris_compress({inner_expr}, request, {enc_s}, {thr});")
                };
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
                let ret_call = if let Some(cond) = &ca.skip_cond {
                    format!(
                        "return ({cond}) === true ? ({next_fn})() : {fn_name}(request, executionCtx, {ca_args}, {next_fn});"
                    )
                } else {
                    format!("return {fn_name}(request, executionCtx, {ca_args}, {next_fn});")
                };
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
            if let Some((rid_path, rid_stmt, rid_mw)) = scoped_req_id {
                if rid_mw.header_name.is_some() {
                    let mut scoped_mws = global_hdr_mws_for_404;
                    scoped_mws.push(StaticHeaderMw {
                        request_ids: vec![rid_mw],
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
                    let body = if let Some(cond) = &ld.skip_cond {
                        format!(
                            "if (!(({cond}) === true)) {{ const __ld = {call}; if (__ld) __lr.headers.append(\"set-cookie\", {val_expr}); }}"
                        )
                    } else {
                        format!(
                            "{{ const __ld = {call}; if (__ld) __lr.headers.append(\"set-cookie\", {val_expr}); }}"
                        )
                    };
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
        } else if let Some((_, rid_mw)) = global_req_id {
            let mut owned_hdr_mws: Vec<StaticHeaderMw> = parsed_entries
                .into_iter()
                .filter(|(_, m)| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
                .map(|(_, m)| m)
                .collect();
            if rid_mw.header_name.is_some() {
                owned_hdr_mws.push(StaticHeaderMw {
                    request_ids: vec![rid_mw],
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
        if let Some(ca) = &global_cache {
            if let Some(cond) = &ca.skip_cond {
                let (fn_name, ca_args) = format_cache_call_args(ca);
                out.push_str(&format!(
                    "    }};\n    return ({cond}) === true ? __pyris_ca_fn() : {fn_name}(request, executionCtx, {ca_args}, __pyris_ca_fn);\n"
                ));
            } else {
                out.push_str("    });\n");
            }
        } else if let Some(cp) = global_compress {
            let enc_s = match &cp.encoding {
                Some(e) => format!("{e:?}"),
                None => "null".to_string(),
            };
            if let Some(cond) = &cp.skip_cond {
                out.push_str(&format!(
                    "    }})();\n    return ({cond}) === true ? __cr : __pyris_compress(__cr, request, {enc_s}, {});\n",
                    cp.threshold
                ));
            } else {
                out.push_str(&format!(
                    "    }})();\n    return __pyris_compress(__cr, request, {enc_s}, {});\n",
                    cp.threshold
                ));
            }
        } else {
            match (global_timing, global_logger) {
                (Some((_, Some(finish))), Some((_, lf_ref, has_skip))) => {
                    let log_end = if has_skip {
                        format!("if (!__lskip) __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);")
                    } else {
                        format!("__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);")
                    };
                    out.push_str(&format!(
                        "    }})();\n    const __lr = {finish};\n    {log_end}\n    return __lr;\n"
                    ));
                }
                (Some((_, Some(finish))), None) => {
                    out.push_str(&format!("    }})();\n    return {finish};\n"));
                }
                (None, Some((_, lf_ref, has_skip))) => {
                    let log_end = if has_skip {
                        format!("if (!__lskip) __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);")
                    } else {
                        format!("__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);")
                    };
                    out.push_str(&format!(
                        "    }})();\n    {log_end}\n    return __lr;\n"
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
        has_get && !has_head,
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

