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
    RuntimeFeatures, can_inline_not_found_for_explicit_call, can_inline_on_error,
};
use super::dispatch_chain::{build_ctx_ctor, emit_chain_return};
pub(super) use super::dispatch_chain::try_inline_chain;
pub(super) use super::dispatch_return::emit_custom_guard_return;
use super::inliner::InlineResponse;
use super::middleware_fusion::{OfficialMwBindings, collect_official_mw_bindings};

pub(super) use super::dispatch_helpers::{
    append_vary_header, can_aot_method_not_allowed, can_inline_header_const_into_next_guard,
    emit_fast_decode, inlined_uses_timing_metrics, is_simple_static_mw_path, mw_path_covers,
    mw_paths_can_overlap, strip_header_nullish_undef, try_rewrite_validator_static_access,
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

    super::dispatch_404::emit_404_and_fallback(
        out,
        app,
        handler_code_map,
        features,
        jsx_ctx,
        &official_mw,
        header_pool,
        chain_pool,
        has_get,
        has_head,
        method_var,
        &async_catch,
        inlined_oe_for_throw,
    );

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

