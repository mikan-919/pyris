//! Static runtime feature analysis, zero-context eligibility, and dead JSX/middleware import pruning.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::{AppIR, HttpMethod, RouteEntry};
use crate::jsx_aot::{self, JsxContext};
use crate::path::PathSegment;
use crate::trie::{InlineCharClass, TrieParam, is_safe_raw_regex, match_inline_char_class};

use super::{build_route_chain, normalized_static_key};
use super::dispatch::try_inline_chain;
use super::inliner::{InlineKind, InlineResponse, InlinedStep, try_inline_dynamic_parts_with_jsx};
use super::middleware_fusion::{
    CustomMwStep, OfficialMwBindings, collect_official_mw_bindings,
    extract_static_header_middleware, is_prunable_official_mw_import,
};

/// Static analysis of which runtime helpers/methods the compiled app actually uses.
#[derive(Debug, Clone)]
pub(super) struct RuntimeFeatures {
    pub(super) needs_context: bool,
    pub(super) needs_request: bool,
    pub(super) req_param: bool,
    pub(super) req_query: bool,
    pub(super) req_queries: bool,
    pub(super) req_header: bool,
    pub(super) req_body: bool,
    pub(super) req_parse_body: bool,
    pub(super) req_validated: bool,
    pub(super) req_route_meta: bool,
    pub(super) ctx_header_merge: bool,
    pub(super) ctx_var: bool,
    pub(super) ctx_text: bool,
    pub(super) ctx_json: bool,
    pub(super) ctx_html: bool,
    pub(super) ctx_body: bool,
    pub(super) ctx_redirect: bool,
    pub(super) ctx_new_response: bool,
    pub(super) ctx_not_found: bool,
    pub(super) ctx_render: bool,
    pub(super) needs_json_const: bool,
    pub(super) needs_html_const: bool,
    pub(super) needs_jstr: bool,
    pub(super) needs_jstr_n: bool,
    pub(super) needs_jstr_dec: bool,
    pub(super) needs_jnum: bool,
    pub(super) needs_jkv: bool,
    pub(super) needs_jkv_t: bool,
    pub(super) needs_jcat: bool,
    pub(super) needs_hesc: bool,
    pub(super) needs_hesc_dec: bool,
    pub(super) needs_hchild: bool,
    pub(super) needs_hattr: bool,
    pub(super) needs_hmap: bool,
    pub(super) inline_char_classes: HashSet<InlineCharClass>,
    pub(super) needs_query_helper: bool,
    pub(super) needs_queries_helper: bool,
    pub(super) needs_query_all_helper: bool,
    pub(super) needs_queries_all_helper: bool,
    pub(super) needs_hdr_dyn_helper: bool,
    pub(super) needs_query_dyn_helper: bool,
    pub(super) needs_queries_dyn_helper: bool,
    pub(super) needs_cookie_dyn_helper: bool,
    pub(super) needs_parse_body_helper: bool,
    pub(super) needs_query_val_helper: bool,
    pub(super) needs_query_obj_helper: bool,
    pub(super) needs_cookie_helper: bool,
    pub(super) needs_cookie_obj_helper: bool,
    pub(super) needs_signed_cookie_helper: bool,
    pub(super) needs_stream_helper: bool,
    pub(super) needs_sse_stream_helper: bool,
    pub(super) needs_runtime_key_helper: bool,
    pub(super) needs_env_helper: bool,
    pub(super) needs_proxy_helper: bool,
    pub(super) needs_accepts_helper: bool,
    pub(super) needs_body_limit_helper: bool,
    pub(super) needs_logger_helper: bool,
    pub(super) needs_timeout_helper: bool,
    pub(super) needs_timing_simple_helper: bool,
    pub(super) needs_timing_metrics_helper: bool,
    pub(super) needs_etag_match_helper: bool,
    pub(super) needs_etag_helper: bool,
    pub(super) needs_compress_helper: bool,
    pub(super) needs_cache_helper: bool,
    pub(super) needs_cache_warn: bool,
    pub(super) needs_mount_helper: bool,
    pub(super) needs_jwt_helper: bool,
    pub(super) needs_jwk_helper: bool,
    pub(super) needs_pretty_json_helper: bool,
    pub(super) needs_language_helper: bool,
    pub(super) needs_ip4_helper: bool,
    pub(super) needs_no_ectx_helper: bool,
    pub(super) needs_basic_creds_helper: bool,
    pub(super) needs_res_hdr_helper: bool,
    pub(super) needs_zval_hdr_helper: bool,
    pub(super) needs_zval_form_helper: bool,
    pub(super) needs_dh_val_helper: bool,
    pub(super) needs_dh_resp_helper: bool,
    pub(super) needs_dec_path: bool,
    pub(super) needs_compose: bool,
    pub(super) needs_compose2: bool,
    pub(super) needs_single: bool,
    pub(super) needs_head_helper: bool,
    pub(super) needs_fetch_try: bool,
}

impl RuntimeFeatures {
    fn full(has_head_auto: bool) -> Self {
        Self {
            needs_context: true,
            needs_request: true,
            req_param: true,
            req_query: true,
            req_queries: true,
            req_header: true,
            req_body: true,
            req_parse_body: true,
            req_validated: true,
            req_route_meta: true,
            ctx_header_merge: true,
            ctx_var: true,
            ctx_text: true,
            ctx_json: true,
            ctx_html: true,
            ctx_body: true,
            ctx_redirect: true,
            ctx_new_response: true,
            ctx_not_found: true,
            ctx_render: true,
            needs_json_const: true,
            needs_html_const: true,
            needs_jstr: true,
            needs_jstr_n: false,
            needs_jstr_dec: true,
            needs_jnum: true,
            needs_jkv: true,
            needs_jkv_t: false,
            needs_jcat: false,
            needs_hesc: false,
            needs_hesc_dec: false,
            needs_hchild: false,
            needs_hattr: false,
            needs_hmap: false,
            inline_char_classes: HashSet::new(),
            needs_query_helper: true,
            needs_queries_helper: false,
            needs_query_all_helper: false,
            needs_queries_all_helper: false,
            needs_parse_body_helper: false,
            needs_query_val_helper: false,
            needs_query_obj_helper: false,
            needs_cookie_helper: false,
            needs_cookie_obj_helper: false,
            needs_signed_cookie_helper: false,
            needs_hdr_dyn_helper: false,
            needs_query_dyn_helper: false,
            needs_queries_dyn_helper: false,
            needs_cookie_dyn_helper: false,
            needs_stream_helper: false,
            needs_sse_stream_helper: false,
            needs_runtime_key_helper: false,
            needs_env_helper: false,
            needs_proxy_helper: false,
            needs_accepts_helper: false,
            needs_body_limit_helper: false,
            needs_logger_helper: false,
            needs_timeout_helper: false,
            needs_timing_simple_helper: false,
            needs_timing_metrics_helper: false,
            needs_etag_match_helper: false,
            needs_etag_helper: false,
            needs_compress_helper: false,
        needs_cache_helper: false,
        needs_cache_warn: false,
        needs_mount_helper: false,
        needs_jwt_helper: false,
        needs_jwk_helper: false,
        needs_pretty_json_helper: false,
        needs_language_helper: false,
        needs_ip4_helper: false,
        needs_no_ectx_helper: false,
        needs_basic_creds_helper: false,
        needs_res_hdr_helper: false,
        needs_zval_hdr_helper: false,
        needs_zval_form_helper: false,
        needs_dh_val_helper: false,
        needs_dh_resp_helper: false,
        needs_dec_path: false,
            needs_compose: true,
            needs_compose2: true,
            needs_single: true,
            needs_head_helper: has_head_auto,
            needs_fetch_try: true,
        }
    }
}

pub(super) fn can_fuse_404_middlewares(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
) -> bool {
    if !app.dynamic_stmts.is_empty() || app.middlewares.is_empty() {
        return false;
    }
    if app.not_found.is_some() && can_inline_not_found_body(app, jsx_ctx).is_none() {
        return false;
    }
    let all_pure_static = app.middlewares.iter().all(|mw| {
        mw.except_paths.is_empty()
            && !mw.handlers.is_empty()
            && mw.handlers.iter().all(|h| {
                handler_code_map.get(&h.id).is_some_and(|mc| {
                    extract_static_header_middleware(mc, official_mw).is_some_and(|m| {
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
                            && m.compresses.is_empty()
                            && m.caches.is_empty()
                            && m.mounts.is_empty()
                            && m.jwt_auths.is_empty()
                            && (m.etags.is_empty() || app.not_found.is_none())
                            && (m.pretty_jsons.is_empty() || app.not_found.is_none())
                            && (m.language_detectors.is_empty()
                                || (app.not_found.is_none()
                                    && m.language_detectors.iter().all(|ld| ld.cache_cookie.is_none())))
                            && !m.has_method_not_allowed
                            && m.ip_restrictions.is_empty()
                            && m.some_guards.is_empty()
                            && m.method_overrides.is_empty()
                            && !m.custom_steps_has_user_call
                            && !m.custom_steps_use_var_placeholders()
                            && !m.custom_steps.iter().any(|s| matches!(s, CustomMwStep::Guard { .. }))
                            && m.custom_post_steps.is_empty()
                    }) || jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some()
                })
            })
    });
    if all_pure_static {
        let all_renderer_only = app.middlewares.iter().all(|mw| {
            mw.handlers.iter().all(|h| {
                handler_code_map
                    .get(&h.id)
                    .is_some_and(|mc| jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some())
            })
        });
        if all_renderer_only
            || app.middlewares.len() == 1
            || app
                .middlewares
                .iter()
                .all(|m| m.path.raw == "*" || m.path.raw == "/*")
        {
            return true;
        }
    }
    // Round 13, 22, 24, 25 & 30: Also fuse 404 when all middlewares are global static-header/renderer/requestId
    // plus pure auth/csrf/custom-guard(sync or async)/cors/scoped-requestId middlewares (at most 1 requestId, at most 1 cors)!
    let mut sorted_mws: Vec<_> = app.middlewares.iter().collect();
    sorted_mws.sort_by_key(|m| m.order);

    let mut total_request_ids = 0usize;
    let mut total_cors = 0usize;
    let mut total_loggers = 0usize;
    let mut total_timings = 0usize;
    let mut total_compresses = 0usize;
    let mut total_caches = 0usize;
    let mut has_global_logger = false;
    let mut has_global_timing = false;
    let mut has_global_compress = false;
    let mut has_global_cache = false;
    let mut has_lang_cookie = false;
    let mut has_any_hdr_mw = false;
    let mut total_method_not_alloweds = 0usize;
    let mut has_async_404 = false;
    let mut cors_paths: Vec<&str> = Vec::new();
    let mut scoped_rid_paths: Vec<&str> = Vec::new();
    let mut scoped_logger_paths: Vec<(usize, &str)> = Vec::new();
    let mut scoped_timing_paths: Vec<(usize, &str)> = Vec::new();
    let mut scoped_compress_paths: Vec<(usize, &str)> = Vec::new();
    let mut scoped_cache_paths: Vec<(usize, &str)> = Vec::new();
    let mut async_mw_indices: Vec<(usize, &str)> = Vec::new();

    for (idx, mw) in sorted_mws.iter().enumerate() {
        if mw.handlers.is_empty() {
            return false;
        }
        let has_except = !mw.except_paths.is_empty();
        let is_global = (mw.path.raw == "*" || mw.path.raw == "/*") && !has_except;
        for h in &mw.handlers {
            let Some(mc) = handler_code_map.get(&h.id) else {
                return false;
            };
            if let Some(m) = extract_static_header_middleware(mc, official_mw) {
                if has_except {
                    if !super::dispatch::is_simple_static_mw_path(&mw.path.raw)
                        || !m.pre.is_empty()
                        || !m.post.is_empty()
                        || !m.post_delete.is_empty()
                        || m.cors.is_some()
                        || !m.z_validators.is_empty()
                        || !m.hono_validators.is_empty()
                        || !m.request_ids.is_empty()
                        || !m.trailing_slashes.is_empty()
                        || !m.body_limits.is_empty()
                        || !m.loggers.is_empty()
                        || !m.timeouts.is_empty()
                        || !m.timings.is_empty()
                        || !m.etags.is_empty()
                        || !m.compresses.is_empty()
                        || !m.caches.is_empty()
                        || !m.mounts.is_empty()
                        || !m.jwt_auths.is_empty()
                        || m.has_async_some_guard()
                        || !m.pretty_jsons.is_empty()
                        || !m.language_detectors.is_empty()
                        || m.has_method_not_allowed
                        || !m.method_overrides.is_empty()
                        || !m.custom_steps.is_empty()
                        || !m.custom_post_steps.is_empty()
                        || m.csrf_guards.iter().any(|cg| cg.is_async())
                    {
                        return false;
                    }
                }
                if !m.z_validators.is_empty()
                    || !m.hono_validators.is_empty()
                    || !m.custom_post_steps.is_empty()
                    || m.custom_steps_use_var_placeholders()
                    || (!m.etags.is_empty() && app.not_found.is_some())
                    || (!m.pretty_jsons.is_empty() && app.not_found.is_some())
                    || (!m.language_detectors.is_empty() && app.not_found.is_some())
                    || (m.language_detectors.iter().any(|ld| ld.cache_cookie.is_some())
                        && !super::dispatch::is_simple_static_mw_path(&mw.path.raw))
                    || (m.has_method_not_allowed
                        && (app.not_found.is_some()
                            || !super::dispatch::is_simple_static_mw_path(&mw.path.raw)
                            || !super::dispatch::can_aot_method_not_allowed(app)))
                {
                    return false;
                }
                if m.has_method_not_allowed {
                    total_method_not_alloweds += 1;
                    if total_method_not_alloweds > 1 {
                        return false;
                    }
                }
                if !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty() {
                    has_any_hdr_mw = true;
                }
                if m.language_detectors.iter().any(|ld| ld.cache_cookie.is_some()) {
                    has_lang_cookie = true;
                }
                if m.cors.is_some() {
                    total_cors += 1;
                    if total_cors > 1
                        || !super::dispatch::is_simple_static_mw_path(&mw.path.raw)
                        || m.cors.as_ref().is_some_and(|c| c.origin.is_async())
                    {
                        return false;
                    }
                    cors_paths.push(mw.path.raw.as_str());
                }
                if !m.request_ids.is_empty() {
                    total_request_ids += m.request_ids.len();
                    if total_request_ids > 1 || !super::dispatch::is_simple_static_mw_path(&mw.path.raw) {
                        return false;
                    }
                    if !is_global {
                        scoped_rid_paths.push(mw.path.raw.as_str());
                    }
                }
                if m.custom_steps_is_async
                    || m.csrf_guards.iter().any(|cg| cg.is_async())
                    || !m.body_limits.is_empty()
                    || !m.jwt_auths.is_empty()
                    || m.has_async_some_guard()
                    || !m.mounts.is_empty()
                    || m.method_overrides
                        .iter()
                        .any(|mo| matches!(mo, super::middleware_fusion::MethodOverrideMode::Form { .. }))
                {
                    if !super::dispatch::is_simple_static_mw_path(&mw.path.raw) {
                        return false;
                    }
                    has_async_404 = true;
                    if m.custom_steps_is_async
                        || m.csrf_guards.iter().any(|cg| cg.is_async())
                        || !m.jwt_auths.is_empty()
                        || m.has_async_some_guard()
                        || !m.mounts.is_empty()
                    {
                        async_mw_indices.push((idx, mw.path.raw.as_str()));
                    }
                }
                if !m.loggers.is_empty() {
                    total_loggers += m.loggers.len();
                    if total_loggers > 1 || !super::dispatch::is_simple_static_mw_path(&mw.path.raw) {
                        return false;
                    }
                    if is_global {
                        has_global_logger = true;
                    } else {
                        scoped_logger_paths.push((idx, mw.path.raw.as_str()));
                    }
                }
                if !m.timings.is_empty() {
                    total_timings += m.timings.len();
                    if total_timings > 1 || !super::dispatch::is_simple_static_mw_path(&mw.path.raw) {
                        return false;
                    }
                    if is_global {
                        has_global_timing = true;
                    } else {
                        scoped_timing_paths.push((idx, mw.path.raw.as_str()));
                    }
                }
                if !m.compresses.is_empty() {
                    total_compresses += m.compresses.len();
                    if total_compresses > 1
                        || !super::dispatch::is_simple_static_mw_path(&mw.path.raw)
                    {
                        return false;
                    }
                    if is_global {
                        has_global_compress = true;
                    } else {
                        scoped_compress_paths.push((idx, mw.path.raw.as_str()));
                    }
                }
                if !m.caches.is_empty() {
                    total_caches += m.caches.len();
                    if total_caches > 1
                        || !super::dispatch::is_simple_static_mw_path(&mw.path.raw)
                    {
                        return false;
                    }
                    if is_global {
                        has_global_cache = true;
                    } else {
                        scoped_cache_paths.push((idx, mw.path.raw.as_str()));
                    }
                }
                if !m.trailing_slashes.is_empty()
                    && !super::dispatch::is_simple_static_mw_path(&mw.path.raw)
                {
                    return false;
                }
                let is_scoped_only = m.pre.is_empty()
                    && m.post.is_empty()
                    && m.post_delete.is_empty()
                    && (m.cors.is_some()
                        || !m.bearer_tokens.is_empty()
                        || !m.basic_auths.is_empty()
                        || !m.csrf_guards.is_empty()
                        || !m.request_ids.is_empty()
                        || !m.trailing_slashes.is_empty()
                        || !m.body_limits.is_empty()
                        || !m.loggers.is_empty()
                        || !m.timeouts.is_empty()
                        || !m.timings.is_empty()
                        || !m.etags.is_empty()
                        || !m.compresses.is_empty()
                        || !m.caches.is_empty()
                        || !m.mounts.is_empty()
                        || !m.jwt_auths.is_empty()
                        || m.has_async_some_guard()
                        || !m.pretty_jsons.is_empty()
                        || !m.language_detectors.is_empty()
                        || m.has_method_not_allowed
                        || !m.ip_restrictions.is_empty()
                        || !m.some_guards.is_empty()
                        || !m.method_overrides.is_empty()
                        || !m.custom_steps.is_empty()
                        || !m.custom_post_steps.is_empty());
                if !is_global && !is_scoped_only {
                    return false;
                }
            } else if !(is_global && jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some()) {
                return false;
            }
        }
    }

    // Ensure async custom middlewares do not overlap any later middleware, cors, or requestId
    for &(a_idx, a_path) in &async_mw_indices {
        for later in &sorted_mws[a_idx + 1..] {
            if super::dispatch::mw_paths_can_overlap(a_path, &later.path.raw) {
                return false;
            }
        }
        if cors_paths.iter().any(|cp| super::dispatch::mw_paths_can_overlap(a_path, cp)) {
            return false;
        }
        if scoped_rid_paths.iter().any(|rp| super::dispatch::mw_paths_can_overlap(a_path, rp)) {
            return false;
        }
        if sorted_mws.iter().any(|m| {
            (m.path.raw == "*" || m.path.raw == "/*")
                && m.handlers.iter().any(|h| {
                    handler_code_map
                        .get(&h.id)
                        .and_then(|mc| extract_static_header_middleware(mc, official_mw))
                        .is_some_and(|sm| !sm.request_ids.is_empty())
                })
        }) {
            return false;
        }
    }

    // Ensure scoped requestId does not overlap cors
    for rp in &scoped_rid_paths {
        if cors_paths.iter().any(|cp| super::dispatch::mw_paths_can_overlap(rp, cp)) {
            return false;
        }
    }

    // Round 77 (v0.6.2): Logger on 404 — bail out when combined with async 404 guards,
    // or when a scoped logger overlaps another non-global middleware, cors, or requestId,
    // or when a global logger is preceded by a guard that could early-return before it.
    if (total_loggers > 0 || total_timings > 0 || total_compresses > 0 || total_caches > 0) && has_async_404 {
        return false;
    }
    if has_lang_cookie && (total_cors > 0 || total_request_ids > 0 || has_any_hdr_mw) {
        return false;
    }
    if total_method_not_alloweds > 0
        && (total_loggers > 0
            || total_timings > 0
            || total_compresses > 0
            || total_caches > 0
            || has_async_404
            || has_lang_cookie)
    {
        return false;
    }
    if (has_global_logger || has_global_timing || has_global_compress || has_global_cache)
        && sorted_mws
            .first()
            .is_some_and(|m| m.path.raw != "*" && m.path.raw != "/*")
    {
        return false;
    }
    if total_compresses > 0 && (total_loggers > 0 || total_timings > 0) {
        return false;
    }
    if total_caches > 0
        && (total_loggers > 0
            || total_timings > 0
            || total_compresses > 0
            || total_cors > 0
            || total_request_ids > 0
            || has_any_hdr_mw)
    {
        return false;
    }
    for &(lg_idx, lp) in &scoped_logger_paths {
        for (other_idx, other) in sorted_mws.iter().enumerate() {
            if other_idx != lg_idx
                && other.path.raw != "*"
                && other.path.raw != "/*"
                && super::dispatch::mw_paths_can_overlap(lp, &other.path.raw)
            {
                return false;
            }
        }
        if cors_paths.iter().any(|cp| super::dispatch::mw_paths_can_overlap(lp, cp))
            || scoped_rid_paths.iter().any(|rp| super::dispatch::mw_paths_can_overlap(lp, rp))
        {
            return false;
        }
    }
    for &(tm_idx, tp) in &scoped_timing_paths {
        for (other_idx, other) in sorted_mws.iter().enumerate() {
            if other_idx != tm_idx
                && other.path.raw != "*"
                && other.path.raw != "/*"
                && super::dispatch::mw_paths_can_overlap(tp, &other.path.raw)
            {
                return false;
            }
        }
        if cors_paths.iter().any(|cp| super::dispatch::mw_paths_can_overlap(tp, cp))
            || scoped_rid_paths.iter().any(|rp| super::dispatch::mw_paths_can_overlap(tp, rp))
        {
            return false;
        }
    }
    for &(cp_idx, cp_path) in &scoped_compress_paths {
        for (other_idx, other) in sorted_mws.iter().enumerate() {
            if other_idx != cp_idx
                && other.path.raw != "*"
                && other.path.raw != "/*"
                && super::dispatch::mw_paths_can_overlap(cp_path, &other.path.raw)
            {
                return false;
            }
        }
        if cors_paths.iter().any(|cp| super::dispatch::mw_paths_can_overlap(cp_path, cp))
            || scoped_rid_paths.iter().any(|rp| super::dispatch::mw_paths_can_overlap(cp_path, rp))
        {
            return false;
        }
    }
    for &(ca_idx, ca_path) in &scoped_cache_paths {
        for (other_idx, other) in sorted_mws.iter().enumerate() {
            if other_idx != ca_idx
                && other.path.raw != "*"
                && other.path.raw != "/*"
                && super::dispatch::mw_paths_can_overlap(ca_path, &other.path.raw)
            {
                return false;
            }
        }
    }

    true
}

#[derive(Default)]
pub(super) struct Disjoint404Plan {
    /// Scoped middlewares disjoint from all other non-global middlewares (emit early-return 404).
    pub(super) early_return_orders: HashSet<usize>,
    /// Overlapping pure sync-guard / SetVar-only / renderer middlewares disjoint from all unfused
    /// middlewares (emit fallthrough guards only, or nothing if SetVar-only).
    pub(super) fallthrough_guard_orders: HashSet<usize>,
    /// Round 68: Connected nested prefix chains of sync static-header + guard/SetVar middlewares
    /// (sorted by registration order, each inner path nested under all outer paths in the group),
    /// disjoint from all middlewares outside the group.
    pub(super) nested_chain_groups: Vec<Vec<usize>>,
}

impl Disjoint404Plan {
    pub(super) fn contains(&self, order: usize) -> bool {
        self.early_return_orders.contains(&order)
            || self.fallthrough_guard_orders.contains(&order)
            || self
                .nested_chain_groups
                .iter()
                .any(|g| g.contains(&order))
    }
    pub(super) fn is_empty(&self) -> bool {
        self.early_return_orders.is_empty()
            && self.fallthrough_guard_orders.is_empty()
            && self.nested_chain_groups.is_empty()
    }
}

pub(super) fn is_nested_mw_path(inner: &str, outer: &str) -> bool {
    if inner == outer {
        return true;
    }
    if let Some(prefix) = outer.strip_suffix("/*") {
        let prefix_slash = format!("{prefix}/");
        return inner == prefix || inner.starts_with(&prefix_slash);
    }
    false
}

/// Round 66 & 67: When full 404 fusion is blocked by an unrelated unfused middleware (e.g. `etag()`
/// or `serveStatic()`), identify:
/// 1. Disjoint scoped middlewares whose handlers are all statically fusable around a 404 response.
/// 2. Connected groups of overlapping pure sync-guard / SetVar-only / renderer middlewares that
///    do not overlap any unfused or header-mutating middleware.
pub(super) fn find_disjoint_fusable_404_mws(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
) -> Disjoint404Plan {
    let mut plan = Disjoint404Plan::default();
    if app.not_found.is_some()
        || !app.dynamic_stmts.is_empty()
        || app.middlewares.is_empty()
        || app.middlewares.iter().any(|mw| !mw.except_paths.is_empty())
    {
        return plan;
    }
    let globals_pure_static = app
        .middlewares
        .iter()
        .filter(|mw| mw.path.raw == "*" || mw.path.raw == "/*")
        .all(|mw| {
            !mw.handlers.is_empty()
                && mw.handlers.iter().all(|h| {
                    handler_code_map.get(&h.id).is_some_and(|mc| {
                        extract_static_header_middleware(mc, official_mw).is_some_and(|m| {
                            m.cors.is_none()
                                && m.bearer_tokens.is_empty()
                                && m.basic_auths.is_empty()
                                && m.z_validators.is_empty()
                                && m.hono_validators.is_empty()
                                && m.csrf_guards.is_empty()
                                && m.trailing_slashes.is_empty()
                                && m.body_limits.is_empty()
                                && m.loggers.is_empty()
                                && m.timings.is_empty()
                                && m.compresses.is_empty()
                                && m.caches.is_empty()
                                && m.mounts.is_empty()
                                && m.jwt_auths.is_empty()
                                && !m.has_async_some_guard()
                                && m.request_ids.is_empty()
                                && m.custom_steps.is_empty()
                                && m.custom_post_steps.is_empty()
                        }) || jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some()
                    })
                })
        });
    if !globals_pure_static {
        return plan;
    }
    let non_global: Vec<_> = app
        .middlewares
        .iter()
        .filter(|mw| mw.path.raw != "*" && mw.path.raw != "/*")
        .collect();
    let mut pure_guard_candidates = HashSet::new();
    let mut nested_hdr_candidates = HashSet::new();
    for mw in &non_global {
        if mw.handlers.is_empty() || !super::dispatch::is_simple_static_mw_path(&mw.path.raw) {
            continue;
        }
        let overlaps_other = non_global.iter().any(|other| {
            other.order != mw.order
                && super::dispatch::mw_paths_can_overlap(&mw.path.raw, &other.path.raw)
        });
        let mut has_cors = false;
        let mut has_rid = false;
        let mut has_logger = false;
        let mut has_timing = false;
        let mut has_compress = false;
        let mut is_pure_sync_guard_or_setvar = true;
        let mut is_sync_hdr_or_guard = true;
        let all_fusable = mw.handlers.iter().all(|h| {
            let Some(mc) = handler_code_map.get(&h.id) else {
                return false;
            };
            if jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some() {
                return true;
            }
            let Some(m) = extract_static_header_middleware(mc, official_mw) else {
                return false;
            };
            if !m.z_validators.is_empty()
                || !m.hono_validators.is_empty()
                || !m.caches.is_empty()
                || !m.mounts.is_empty()
                || m.custom_steps_use_var_placeholders()
            {
                return false;
            }
            if m.cors.is_some()
                || !m.request_ids.is_empty()
                || !m.loggers.is_empty()
                || !m.timings.is_empty()
                || !m.compresses.is_empty()
                || !m.jwt_auths.is_empty()
                || m.has_async_some_guard()
                || m.custom_steps_is_async
                || m.custom_steps_has_user_call
                || !m.custom_post_steps.is_empty()
                || m.csrf_guards.iter().any(|cg| cg.has_callback())
            {
                is_sync_hdr_or_guard = false;
                is_pure_sync_guard_or_setvar = false;
            } else if !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty() {
                is_pure_sync_guard_or_setvar = false;
            }
            if !m.loggers.is_empty() {
                if overlaps_other || has_logger || m.loggers.len() > 1 {
                    return false;
                }
                has_logger = true;
            }
            if !m.timings.is_empty() {
                if overlaps_other || has_timing || m.timings.len() > 1 {
                    return false;
                }
                has_timing = true;
            }
            if !m.compresses.is_empty() {
                if overlaps_other || has_compress || m.compresses.len() > 1 {
                    return false;
                }
                has_compress = true;
            }
            if m.cors.is_some() {
                if has_cors {
                    return false;
                }
                has_cors = true;
            }
            if !m.request_ids.is_empty() {
                if has_rid || m.request_ids.len() > 1 {
                    return false;
                }
                has_rid = true;
            }
            true
        });
        if !all_fusable || (has_cors && has_rid) {
            continue;
        }
        if !overlaps_other {
            plan.early_return_orders.insert(mw.order);
        } else if is_pure_sync_guard_or_setvar {
            pure_guard_candidates.insert(mw.order);
            nested_hdr_candidates.insert(mw.order);
        } else if is_sync_hdr_or_guard {
            nested_hdr_candidates.insert(mw.order);
        }
    }
    // Fixed-point prune: keep only pure_guard_candidates whose overlapping neighbors are ALL also in pure_guard_candidates.
    loop {
        let mut removed = Vec::new();
        for &order in &pure_guard_candidates {
            let mw = non_global.iter().find(|m| m.order == order).unwrap();
            let overlaps_non_candidate = non_global.iter().any(|other| {
                other.order != order
                    && !pure_guard_candidates.contains(&other.order)
                    && super::dispatch::mw_paths_can_overlap(&mw.path.raw, &other.path.raw)
            });
            if overlaps_non_candidate {
                removed.push(order);
            }
        }
        if removed.is_empty() {
            break;
        }
        for o in removed {
            pure_guard_candidates.remove(&o);
        }
    }
    plan.fallthrough_guard_orders = pure_guard_candidates;

    // Round 68: Connected nested prefix chains with static headers (excluding those already handled
    // by fallthrough_guard_orders).
    for &o in &plan.fallthrough_guard_orders {
        nested_hdr_candidates.remove(&o);
    }
    loop {
        let mut removed = Vec::new();
        for &order in &nested_hdr_candidates {
            let mw = non_global.iter().find(|m| m.order == order).unwrap();
            let overlaps_outside = non_global.iter().any(|other| {
                other.order != order
                    && !nested_hdr_candidates.contains(&other.order)
                    && super::dispatch::mw_paths_can_overlap(&mw.path.raw, &other.path.raw)
            });
            if overlaps_outside {
                removed.push(order);
            }
        }
        if removed.is_empty() {
            break;
        }
        for o in removed {
            nested_hdr_candidates.remove(&o);
        }
    }
    let mut visited = HashSet::new();
    let mut sorted_candidates: Vec<usize> = nested_hdr_candidates.iter().copied().collect();
    sorted_candidates.sort_unstable();
    for start in sorted_candidates {
        if !visited.insert(start) {
            continue;
        }
        let mut comp = vec![start];
        let mut queue = vec![start];
        while let Some(cur) = queue.pop() {
            let cur_mw = non_global.iter().find(|m| m.order == cur).unwrap();
            for &cand in &nested_hdr_candidates {
                if !visited.contains(&cand) {
                    let cand_mw = non_global.iter().find(|m| m.order == cand).unwrap();
                    if super::dispatch::mw_paths_can_overlap(&cur_mw.path.raw, &cand_mw.path.raw) {
                        visited.insert(cand);
                        comp.push(cand);
                        queue.push(cand);
                    }
                }
            }
        }
        comp.sort_unstable();
        let is_nested_chain = (0..comp.len()).all(|i| {
            let outer = non_global.iter().find(|m| m.order == comp[i]).unwrap();
            ((i + 1)..comp.len()).all(|j| {
                let inner = non_global.iter().find(|m| m.order == comp[j]).unwrap();
                is_nested_mw_path(&inner.path.raw, &outer.path.raw)
            })
        });
        if is_nested_chain && !comp.is_empty() {
            plan.nested_chain_groups.push(comp);
        }
    }
    plan
}

pub(super) fn can_inline_not_found_body(app: &AppIR, jsx_ctx: &JsxContext) -> Option<InlineResponse> {
    if !app.dynamic_stmts.is_empty() {
        return None;
    }
    can_inline_not_found_for_explicit_call(app, jsx_ctx)
}

/// Zero-Context inlinable custom `app.notFound(...)` body usable for explicit `c.notFound()`
/// calls inside static Zero-Context route handlers (even in hybrid apps with unrelated dynamic statements).
pub(super) fn can_inline_not_found_for_explicit_call(
    app: &AppIR,
    jsx_ctx: &JsxContext,
) -> Option<InlineResponse> {
    if app.dynamic_stmts.iter().any(|s| s.contains(".notFound(")) {
        return None;
    }
    let nf = app.not_found.as_ref()?;
    let inlined = try_inline_dynamic_parts_with_jsx(&nf.js_code, &[], jsx_ctx, None)?;
    if inlined.is_async
        || !inlined.preamble.is_empty()
        || !inlined.steps.is_empty()
        || !inlined.dyn_headers.is_empty()
        || matches!(
            inlined.kind,
            InlineKind::RedirectDynamic | InlineKind::RawResponse | InlineKind::Throw
        )
        || super::inliner::contains_throw(&inlined)
    {
        return None;
    }
    Some(inlined)
}

pub(super) fn can_inline_not_found(app: &AppIR, jsx_ctx: &JsxContext) -> Option<InlineResponse> {
    if !app.middlewares.is_empty() {
        return None;
    }
    can_inline_not_found_body(app, jsx_ctx)
}

// Optimization 39: Zero-context inlining for simple `(err, c) => c.json(...)` / `c.text(...)` onError handlers
pub(super) fn can_inline_on_error(app: &AppIR, jsx_ctx: &JsxContext) -> Option<InlineResponse> {
    use oxc_ast::ast::{BindingPattern, Expression, Statement};
    let oe = app.on_error.as_ref()?;
    let wrapped = format!("({});", oe.js_code);
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let expr = match &stmt.expression {
        Expression::ParenthesizedExpression(p) => &p.expression,
        other => other,
    };
    let Expression::ArrowFunctionExpression(arrow) = expr else {
        return None;
    };
    if arrow.r#async || arrow.params.items.len() != 2 {
        return None;
    }
    let BindingPattern::BindingIdentifier(err_id) = &arrow.params.items[0].pattern else {
        return None;
    };
    let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[1].pattern else {
        return None;
    };
    let body_src = &wrapped[arrow.body.span().start as usize..arrow.body.span().end as usize];
    let err_name = err_id.name.as_str();
    if err_name != "err" && body_src.contains(err_name) {
        return None;
    }
    let synthetic = if let Some(Expression::ConditionalExpression(cond)) = arrow.body.as_expression() {
        let test_src = &wrapped[cond.test.span().start as usize..cond.test.span().end as usize];
        let cons_src =
            &wrapped[cond.consequent.span().start as usize..cond.consequent.span().end as usize];
        let alt_src =
            &wrapped[cond.alternate.span().start as usize..cond.alternate.span().end as usize];
        format!(
            "({}) => {{ if ({test_src}) {{ return {cons_src}; }} return {alt_src}; }}",
            c_id.name.as_str()
        )
    } else {
        format!("({}) => {body_src}", c_id.name.as_str())
    };
    let inlined = try_inline_dynamic_parts_with_jsx(&synthetic, &[], jsx_ctx, None)?;
    if inlined.is_async
        || !inlined.preamble.is_empty()
        || matches!(inlined.kind, InlineKind::RedirectDynamic | InlineKind::RawResponse)
        || super::inliner::contains_throw(&inlined)
    {
        return None;
    }
    Some(inlined)
}

pub(super) fn analyze_runtime_features(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    inlined_only_handlers: &HashSet<String>,
    jsx_ctx: &JsxContext,
    kept_imports: &[String],
) -> RuntimeFeatures {
    let has_get = app.routes.iter().any(|r| r.method == HttpMethod::Get);
    let has_head = app.routes.iter().any(|r| r.method == HttpMethod::Head);
    let has_head_auto =
        (has_get || (!app.middlewares.is_empty() && app.dynamic_stmts.is_empty())) && !has_head;

    let mut inline_char_classes = HashSet::new();
    for route in &app.routes {
        for seg in &route.path.segments {
            if let PathSegment::Param {
                regex: Some(re), ..
            } = seg
            {
                if let Some(cls) = match_inline_char_class(re) {
                    inline_char_classes.insert(cls);
                }
            }
        }
    }

    let official_mw = collect_official_mw_bindings(app);
    let fuse_404_mw_raw = can_fuse_404_middlewares(app, handler_code_map, &official_mw, jsx_ctx)
        || super::dispatch_not_found::can_emit_unified_404_middlewares(
            app,
            handler_code_map,
            &official_mw,
            jsx_ctx,
        );
    let fuse_404_mw = if fuse_404_mw_raw {
        true
    } else {
        let plan = find_disjoint_fusable_404_mws(app, handler_code_map, &official_mw, jsx_ctx);
        !plan.is_empty()
            && app
                .middlewares
                .iter()
                .filter(|mw| mw.path.raw != "*" && mw.path.raw != "/*")
                .all(|mw| plan.contains(mw.order))
    };

    let mut all_non_inlined_code = String::new();
    for s in &app.passthrough_stmts {
        all_non_inlined_code.push_str(s);
        all_non_inlined_code.push('\n');
    }
    for scope in &app.module_scopes {
        for s in &scope.stmts {
            all_non_inlined_code.push_str(s);
            all_non_inlined_code.push('\n');
        }
        for h in &scope.handlers {
            if !inlined_only_handlers.contains(&h.id) {
                all_non_inlined_code.push_str(&h.js_code);
                all_non_inlined_code.push('\n');
            }
        }
    }

    let mut has_non_inlined_route = false;
    let mut needs_compose = !app.middlewares.is_empty() && !fuse_404_mw;
    let mut needs_compose2 = false;
    let mut needs_single = false;
    let mut has_dynamic_route = false;
    let mut has_user_call = false;
    let mut needs_json_const = false;
    let mut needs_html_const = false;
    let mut needs_decode_inline = false;
    let mut needs_jstr = false;
    let mut needs_jstr_dec = false;
    let mut needs_jnum = false;
    let mut needs_jkv = false;
    let mut needs_hesc = false;
    let mut needs_hesc_dec = false;
    let mut needs_hchild = false;
    let mut needs_hmap = false;
    let mut needs_query_helper = false;
    let mut needs_queries_helper = false;
    let mut needs_query_all_helper = false;
    let mut needs_queries_all_helper = false;
    let mut needs_parse_body_helper = false;
    let mut needs_query_obj_helper = false;
    let mut needs_cookie_helper = false;
    let mut needs_cookie_obj_helper = false;

    for mw in &app.middlewares {
        for h in &mw.handlers {
            if !inlined_only_handlers.contains(&h.id) {
                all_non_inlined_code.push_str(&h.js_code);
                all_non_inlined_code.push('\n');
            }
            if fuse_404_mw {
                if let Some(m) = handler_code_map
                    .get(&h.id)
                    .and_then(|mc| extract_static_header_middleware(mc, &official_mw))
                {
                    if (m.custom_steps_has_user_call && !m.custom_steps_is_async)
                        || (m.custom_post_has_user_call && !m.custom_post_is_async)
                        || m.cors
                            .as_ref()
                            .is_some_and(|c| c.origin.has_user_call() && !c.origin.is_async())
                        || m.csrf_guards
                            .iter()
                            .any(|cg| cg.has_user_call() && !cg.is_async())
                    {
                        has_user_call = true;
                    }
                    let mut mw_404_expr = String::new();
                    if let Some(super::middleware_fusion::CorsOrigin::Dynamic { expr_js, .. }) =
                        m.cors.as_ref().map(|c| &c.origin)
                    {
                        mw_404_expr.push(' ');
                        mw_404_expr.push_str(expr_js);
                    }
                    for cg in &m.csrf_guards {
                        if let Some(cb) = &cg.origin_cb {
                            mw_404_expr.push(' ');
                            mw_404_expr.push_str(&cb.expr_js);
                        }
                        if let Some(cb) = &cg.sec_fetch_site_cb {
                            mw_404_expr.push(' ');
                            mw_404_expr.push_str(&cb.expr_js);
                        }
                    }
                    for cps in &m.custom_post_steps {
                        cps.push_all_exprs(&mut mw_404_expr);
                    }
                    for to in &m.timeouts {
                        if let Some(cond) = &to.skip_cond {
                            mw_404_expr.push(' ');
                            mw_404_expr.push_str(cond);
                        }
                    }
                    for et in &m.etags {
                        if let Some(cond) = &et.skip_cond {
                            mw_404_expr.push(' ');
                            mw_404_expr.push_str(cond);
                        }
                    }
                    for cp in &m.compresses {
                        if let Some(cond) = &cp.skip_cond {
                            mw_404_expr.push(' ');
                            mw_404_expr.push_str(cond);
                        }
                    }
                    for lg in &m.loggers {
                        if let Some(cond) = &lg.skip_cond {
                            mw_404_expr.push(' ');
                            mw_404_expr.push_str(cond);
                        }
                    }
                    for tm in &m.timings {
                        if let Some(cond) = &tm.skip_cond {
                            mw_404_expr.push(' ');
                            mw_404_expr.push_str(cond);
                        }
                    }
                    for pj in &m.pretty_jsons {
                        if let Some(cond) = &pj.skip_cond {
                            mw_404_expr.push(' ');
                            mw_404_expr.push_str(cond);
                        }
                    }
                    if mw_404_expr.contains("__pyris_get_cookie(") {
                        needs_cookie_helper = true;
                    }
                    if mw_404_expr.contains("__pyris_query(") {
                        needs_query_helper = true;
                    }
                    if mw_404_expr.contains("__pyris_queries(") {
                        needs_queries_helper = true;
                    }
                    for step in &m.custom_steps {
                        let s_ref = match step {
                            CustomMwStep::LocalConst { expr, .. }
                            | CustomMwStep::SetVar { expr, .. }
                            | CustomMwStep::Stmt(expr) => expr.as_str(),
                            CustomMwStep::Guard { cond, res, .. } => {
                                if res.body_expr.contains("__pyris_jstr(") {
                                    needs_jstr = true;
                                }
                                if res.body_expr.contains("__pyris_jnum(") {
                                    needs_jnum = true;
                                }
                                if res.body_expr.contains("__pyris_jkv(") {
                                    needs_jkv = true;
                                    needs_jstr = true;
                                }
                                cond.as_str()
                            }
                        };
                        if s_ref.contains("__pyris_get_cookie(") {
                            needs_cookie_helper = true;
                        }
                        if s_ref.contains("__pyris_query(") {
                            needs_query_helper = true;
                        }
                        if s_ref.contains("__pyris_queries(") {
                            needs_queries_helper = true;
                        }
                    }
                }
            }
        }
    }

    let inlined_oe_for_throw = can_inline_on_error(app, jsx_ctx);
    let inlined_nf_for_call = can_inline_not_found_for_explicit_call(app, jsx_ctx);
    let dispatch_branches = resolve_route_dispatch_branches(app);
    for (route, branches) in app.routes.iter().zip(dispatch_branches.iter()) {
        if !route.path.is_static() {
            has_dynamic_route = true;
        }
        let dummy_params = route_dummy_params(route);
        for branch in branches {
            let chain = &branch.chain;
            let inline_parts = try_inline_chain(
                chain,
                &dummy_params,
                branch.allow_non_options,
                handler_code_map,
                &official_mw,
                jsx_ctx,
                Some(route.path.raw.as_str()),
                inlined_oe_for_throw.as_ref(),
                inlined_nf_for_call.as_ref(),
            );

            if let Some((inlined, static_mws)) = inline_parts {
                if inlined.has_user_call && !inlined.is_async {
                    has_user_call = true;
                }
                if static_mws.is_empty() && inlined.status == 200 && inlined.extra_headers.is_empty() {
                    match inlined.kind {
                        InlineKind::Json => needs_json_const = true,
                        InlineKind::Html => needs_html_const = true,
                        _ => {}
                    }
                }
                let mut all_expr = format!("{} {}", inlined.preamble.join(" "), inlined.body_expr);
                for (dk, dv, _) in &inlined.dyn_headers {
                    all_expr.push(' ');
                    all_expr.push_str(dk);
                    all_expr.push(' ');
                    all_expr.push_str(dv);
                }
                for (mw_idx, mw) in static_mws.iter().enumerate() {
                    if (mw.custom_steps_has_user_call
                        || mw.custom_post_has_user_call
                        || !mw.loggers.is_empty()
                        || mw.cors.as_ref().is_some_and(|c| c.origin.has_user_call())
                        || mw.csrf_guards.iter().any(|cg| cg.has_user_call()))
                        && !inlined.is_async
                    {
                        has_user_call = true;
                    }
                    if let Some(super::middleware_fusion::CorsOrigin::Dynamic { expr_js, .. }) =
                        mw.cors.as_ref().map(|c| &c.origin)
                    {
                        all_expr.push(' ');
                        all_expr.push_str(expr_js);
                    }
                    for cg in &mw.csrf_guards {
                        if let Some(cb) = &cg.origin_cb {
                            all_expr.push(' ');
                            all_expr.push_str(&cb.expr_js);
                        }
                        if let Some(cb) = &cg.sec_fetch_site_cb {
                            all_expr.push(' ');
                            all_expr.push_str(&cb.expr_js);
                        }
                    }
                    for cps in &mw.custom_post_steps {
                        cps.push_all_exprs(&mut all_expr);
                    }
                    for step in &mw.custom_steps {
                        match step {
                            CustomMwStep::LocalConst { expr, .. }
                            | CustomMwStep::SetVar { expr, .. }
                            | CustomMwStep::Stmt(expr) => {
                                all_expr.push(' ');
                                all_expr.push_str(expr);
                            }
                            CustomMwStep::Guard { cond, res, .. } => {
                                if mw_idx == 0 && res.status == 200 && res.extra_headers.is_empty() {
                                    match res.kind {
                                        InlineKind::Json => needs_json_const = true,
                                        InlineKind::Html => needs_html_const = true,
                                        _ => {}
                                    }
                                }
                                all_expr.push(' ');
                                all_expr.push_str(cond);
                                all_expr.push(' ');
                                all_expr.push_str(&res.body_expr);
                            }
                        }
                    }
                    for hv in &mw.hono_validators {
                        if hv.has_user_call && !inlined.is_async {
                            has_user_call = true;
                        }
                        all_expr.push(' ');
                        all_expr.push_str(&hv.return_expr);
                        for step in &hv.steps {
                            match step {
                                CustomMwStep::LocalConst { expr, .. }
                                | CustomMwStep::SetVar { expr, .. }
                                | CustomMwStep::Stmt(expr) => {
                                    all_expr.push(' ');
                                    all_expr.push_str(expr);
                                }
                                CustomMwStep::Guard { cond, res, .. } => {
                                    if mw_idx == 0 && res.status == 200 && res.extra_headers.is_empty() {
                                        match res.kind {
                                            InlineKind::Json => needs_json_const = true,
                                            InlineKind::Html => needs_html_const = true,
                                            _ => {}
                                        }
                                    }
                                    all_expr.push(' ');
                                    all_expr.push_str(cond);
                                    all_expr.push(' ');
                                    all_expr.push_str(&res.body_expr);
                                }
                            }
                        }
                    }
                }
                for step in &inlined.steps {
                    match step {
                        InlinedStep::Stmt(s) => {
                            all_expr.push(' ');
                            all_expr.push_str(s);
                        }
                        InlinedStep::EarlyReturn(er) => {
                            if static_mws.is_empty()
                                && er.res.status == 200
                                && er.res.extra_headers.is_empty()
                            {
                                match er.res.kind {
                                    InlineKind::Json => needs_json_const = true,
                                    InlineKind::Html => needs_html_const = true,
                                    _ => {}
                                }
                            }
                            all_expr.push(' ');
                            all_expr.push_str(&er.cond);
                            for s in &er.stmts {
                                all_expr.push(' ');
                                all_expr.push_str(s);
                            }
                            all_expr.push(' ');
                            all_expr.push_str(&er.res.body_expr);
                        }
                        InlinedStep::TryReturn { stmts, res, .. } => {
                            if static_mws.is_empty()
                                && res.status == 200
                                && res.extra_headers.is_empty()
                            {
                                match res.kind {
                                    InlineKind::Json => needs_json_const = true,
                                    InlineKind::Html => needs_html_const = true,
                                    _ => {}
                                }
                            }
                            for s in stmts {
                                all_expr.push(' ');
                                all_expr.push_str(s);
                            }
                            all_expr.push(' ');
                            all_expr.push_str(&res.body_expr);
                        }
                        InlinedStep::TryCatchReturn {
                            stmts,
                            catch_stmts,
                            res,
                            ..
                        } => {
                            if static_mws.is_empty()
                                && res.status == 200
                                && res.extra_headers.is_empty()
                            {
                                match res.kind {
                                    InlineKind::Json => needs_json_const = true,
                                    InlineKind::Html => needs_html_const = true,
                                    _ => {}
                                }
                            }
                            for s in stmts {
                                all_expr.push(' ');
                                all_expr.push_str(s);
                            }
                            for s in catch_stmts {
                                all_expr.push(' ');
                                all_expr.push_str(s);
                            }
                            all_expr.push(' ');
                            all_expr.push_str(&res.body_expr);
                        }
                    }
                }
                if all_expr.contains("__pyris_decode(") {
                    needs_decode_inline = true;
                }
                if all_expr.contains("__pyris_jstr(") {
                    needs_jstr = true;
                }
                if all_expr.contains("__pyris_jstr_dec(") {
                    needs_jstr_dec = true;
                }
                if all_expr.contains("__pyris_jnum(") {
                    needs_jnum = true;
                }
                if all_expr.contains("__pyris_jkv(") {
                    needs_jkv = true;
                    needs_jstr = true;
                }
                if all_expr.contains("__pyris_hesc(") {
                    needs_hesc = true;
                }
                if all_expr.contains("__pyris_hesc_dec(") {
                    needs_hesc_dec = true;
                    needs_hesc = true;
                }
                if all_expr.contains("__pyris_hchild(") {
                    needs_hchild = true;
                    needs_hesc = true;
                }
                if all_expr.contains("__pyris_hmap(") {
                    needs_hmap = true;
                }
                if all_expr.contains("__pyris_query(") {
                    needs_query_helper = true;
                }
                if all_expr.contains("__pyris_queries(") {
                    needs_queries_helper = true;
                }
                if all_expr.contains("__pyris_query_all(") {
                    needs_query_all_helper = true;
                }
                if all_expr.contains("__pyris_queries_all(") {
                    needs_queries_all_helper = true;
                }
                if all_expr.contains("__pyris_parse_body(") {
                    needs_parse_body_helper = true;
                }
                if all_expr.contains("__pyris_get_cookie(") {
                    needs_cookie_helper = true;
                }
                if all_expr.contains("__pyris_cookies_obj(") {
                    needs_cookie_obj_helper = true;
                }
                if static_mws.iter().any(|m| {
                    m.z_validators.iter().any(|z| z.target == "query")
                        || m.hono_validators.iter().any(|hv| hv.target == "query")
                        || m.define_handler_form2
                            .as_ref()
                            .is_some_and(|dh| dh.inputs.iter().any(|(t, _)| t == "query"))
                }) {
                    needs_query_obj_helper = true;
                }
                if static_mws.iter().any(|m| {
                    m.z_validators.iter().any(|z| z.target == "cookie")
                        || m.hono_validators.iter().any(|hv| {
                            hv.target == "cookie" && hono_validator_needs_cookie_obj(hv)
                        })
                        || m.define_handler_form2
                            .as_ref()
                            .is_some_and(|dh| dh.inputs.iter().any(|(t, _)| t == "cookie"))
                }) {
                    needs_cookie_obj_helper = true;
                }
                if static_mws.iter().any(|m| {
                    m.hono_validators.iter().any(|hv| {
                        hv.target == "cookie" && !hono_validator_needs_cookie_obj(hv)
                    })
                }) {
                    needs_cookie_helper = true;
                }
                if static_mws.iter().any(|m| {
                    m.z_validators.iter().any(|z| z.target == "param")
                        || m.hono_validators.iter().any(|hv| hv.target == "param")
                        || m.define_handler_form2
                            .as_ref()
                            .is_some_and(|dh| dh.inputs.iter().any(|(t, _)| t == "param"))
                }) && dummy_params.iter().any(|p| !p.safe_raw)
                {
                    needs_decode_inline = true;
                }
            } else {
                has_non_inlined_route = true;
                if chain.len() == 2 {
                    needs_compose2 = true;
                } else if chain.len() > 2 {
                    needs_compose = true;
                } else {
                    needs_single = true;
                }
                for h in &route.handlers {
                    all_non_inlined_code.push_str(&h.js_code);
                    all_non_inlined_code.push('\n');
                }
            }
        }
    }

    let inlined_nf = if app.middlewares.is_empty() || fuse_404_mw {
        can_inline_not_found_body(app, jsx_ctx)
    } else {
        None
    };
    if let Some(nf_inlined) = &inlined_nf {
        if nf_inlined.has_user_call {
            has_user_call = true;
        }
        if nf_inlined.status == 200 && nf_inlined.extra_headers.is_empty() {
            match nf_inlined.kind {
                InlineKind::Json => needs_json_const = true,
                InlineKind::Html => needs_html_const = true,
                _ => {}
            }
        }
        if nf_inlined.body_expr.contains("__pyris_jstr(") {
            needs_jstr = true;
        }
        if nf_inlined.body_expr.contains("__pyris_jnum(") {
            needs_jnum = true;
        }
        if nf_inlined.body_expr.contains("__pyris_jkv(") {
            needs_jkv = true;
            needs_jstr = true;
        }
        if nf_inlined.body_expr.contains("__pyris_hesc(") {
            needs_hesc = true;
        }
        if nf_inlined.body_expr.contains("__pyris_hchild(") {
            needs_hchild = true;
            needs_hesc = true;
        }
        if nf_inlined.body_expr.contains("__pyris_query(") {
            needs_query_helper = true;
        }
        if nf_inlined.body_expr.contains("__pyris_queries(") {
            needs_queries_helper = true;
        }
        if nf_inlined.body_expr.contains("__pyris_query_all(") {
            needs_query_all_helper = true;
        }
        if nf_inlined.body_expr.contains("__pyris_queries_all(") {
            needs_queries_all_helper = true;
        }
        if nf_inlined.body_expr.contains("__pyris_get_cookie(") {
            needs_cookie_helper = true;
        }
        if nf_inlined.body_expr.contains("__pyris_cookies_obj(") {
            needs_cookie_obj_helper = true;
        }
    } else if let Some(nf) = &app.not_found {
        all_non_inlined_code.push_str(&nf.js_code);
        all_non_inlined_code.push('\n');
    }
    let inlined_oe = can_inline_on_error(app, jsx_ctx);
    if let Some(oe_inlined) = &inlined_oe {
        if oe_inlined.has_user_call {
            has_user_call = true;
        }
        if oe_inlined.status == 200 && oe_inlined.extra_headers.is_empty() {
            match oe_inlined.kind {
                InlineKind::Json => needs_json_const = true,
                InlineKind::Html => needs_html_const = true,
                _ => {}
            }
        }
        if oe_inlined.body_expr.contains("__pyris_jstr(") {
            needs_jstr = true;
        }
        if oe_inlined.body_expr.contains("__pyris_jnum(") {
            needs_jnum = true;
        }
        if oe_inlined.body_expr.contains("__pyris_jkv(") {
            needs_jkv = true;
            needs_jstr = true;
        }
        if oe_inlined.body_expr.contains("__pyris_hesc(") {
            needs_hesc = true;
        }
        if oe_inlined.body_expr.contains("__pyris_hchild(") {
            needs_hchild = true;
            needs_hesc = true;
        }
        if oe_inlined.body_expr.contains("__pyris_query(") {
            needs_query_helper = true;
        }
        if oe_inlined.body_expr.contains("__pyris_queries(") {
            needs_queries_helper = true;
        }
    } else if let Some(oe) = &app.on_error {
        all_non_inlined_code.push_str(&oe.js_code);
        all_non_inlined_code.push('\n');
    }
    for se in &app.sub_on_errors {
        all_non_inlined_code.push_str(&se.js_code);
        all_non_inlined_code.push('\n');
    }

    let needs_context = has_non_inlined_route
        || (!app.middlewares.is_empty() && !fuse_404_mw)
        || (app.not_found.is_some() && inlined_nf.is_none())
        || (app.on_error.is_some() && inlined_oe.is_none())
        || !app.sub_on_errors.is_empty();

    if !needs_context && app.dynamic_stmts.is_empty() {
        return RuntimeFeatures {
            needs_context: false,
            needs_request: false,
            req_param: needs_decode_inline,
            req_query: false,
            req_queries: false,
            req_header: false,
            req_body: false,
            req_parse_body: false,
            req_validated: false,
            req_route_meta: false,
            ctx_header_merge: false,
            ctx_var: false,
            ctx_text: false,
            ctx_json: false,
            ctx_html: false,
            ctx_body: false,
            ctx_redirect: false,
            ctx_new_response: false,
            ctx_not_found: false,
            ctx_render: false,
            needs_json_const,
            needs_html_const,
            needs_jstr,
            needs_jstr_n: false,
            needs_jstr_dec,
            needs_jnum,
            needs_jkv,
            needs_jkv_t: false,
            needs_jcat: false,
            needs_hesc,
            needs_hesc_dec,
            needs_hchild,
            needs_hattr: false,
            needs_hmap,
            inline_char_classes,
            needs_query_helper,
            needs_queries_helper,
            needs_query_all_helper,
            needs_queries_all_helper,
            needs_parse_body_helper,
            needs_query_val_helper: false,
            needs_query_obj_helper,
            needs_cookie_helper,
            needs_cookie_obj_helper,
            needs_signed_cookie_helper: false,
            needs_hdr_dyn_helper: false,
            needs_query_dyn_helper: false,
            needs_queries_dyn_helper: false,
            needs_cookie_dyn_helper: false,
            needs_stream_helper: false,
            needs_sse_stream_helper: false,
            needs_runtime_key_helper: false,
            needs_env_helper: false,
            needs_proxy_helper: false,
            needs_accepts_helper: false,
            needs_body_limit_helper: false,
            needs_logger_helper: false,
            needs_timeout_helper: false,
            needs_timing_simple_helper: false,
            needs_timing_metrics_helper: false,
            needs_etag_match_helper: false,
            needs_etag_helper: false,
            needs_compress_helper: false,
        needs_cache_helper: false,
        needs_cache_warn: false,
        needs_mount_helper: false,
        needs_jwt_helper: false,
        needs_jwk_helper: false,
        needs_pretty_json_helper: false,
        needs_language_helper: false,
        needs_ip4_helper: false,
        needs_no_ectx_helper: false,
        needs_basic_creds_helper: false,
        needs_res_hdr_helper: false,
        needs_zval_hdr_helper: false,
        needs_zval_form_helper: false,
        needs_dh_val_helper: false,
        needs_dh_resp_helper: false,
        needs_dec_path: false,
            needs_compose: false,
            needs_compose2: false,
            needs_single: false,
            needs_head_helper: false,
            needs_fetch_try: has_user_call || app.on_error.is_some(),
        };
    }

    // When __PyrisContext is emitted, __pyris_compose* / __pyris_single may still invoke
    // __pyris_not_found(c) or __pyris_on_error(err, c) with a Context instance, so ensure
    // any Context/Request methods used by custom notFound/onError are retained on __PyrisContext.
    if inlined_nf.is_some() {
        if let Some(nf) = &app.not_found {
            all_non_inlined_code.push_str(&nf.js_code);
            all_non_inlined_code.push('\n');
        }
    }
    if inlined_oe.is_some() {
        if let Some(oe) = &app.on_error {
            all_non_inlined_code.push_str(&oe.js_code);
            all_non_inlined_code.push('\n');
        }
    }

    // Conservative fallback when unknown external imports remain or dynamic fallback registrations
    // exist. Known official `hono/*` & `zod` imports contribute only their verified Context/Request
    // surface so unused runtime methods and query helpers can still be tree-shaken.
    let mut imp_f = KnownImportFeatures::default();
    let all_imports_known = kept_imports
        .iter()
        .all(|imp| apply_known_import_features(imp, &mut imp_f));
    if !all_imports_known || !app.dynamic_stmts.is_empty() {
        let mut full = RuntimeFeatures::full(has_head_auto);
        full.inline_char_classes = inline_char_classes;
        full.needs_jstr = needs_jstr;
        full.needs_jstr_dec = needs_jstr_dec;
        full.needs_jnum = needs_jnum;
        full.needs_jkv = needs_jkv;
        full.needs_hesc = needs_hesc;
        full.needs_hesc_dec = needs_hesc_dec;
        full.needs_hchild = needs_hchild;
        full.needs_hmap = needs_hmap;
        full.needs_query_helper = needs_query_helper;
        full.needs_queries_helper = needs_queries_helper;
        full.needs_query_all_helper = needs_query_all_helper;
        full.needs_queries_all_helper = needs_queries_all_helper;
        full.needs_parse_body_helper = needs_parse_body_helper;
        full.needs_query_obj_helper = needs_query_obj_helper;
        full.needs_cookie_helper = needs_cookie_helper;
        full.needs_cookie_obj_helper = needs_cookie_obj_helper;
        return full;
    }

    let src = &all_non_inlined_code;
    let req_param = has_dynamic_route || needs_decode_inline || src.contains(".param(");
    let req_query = src.contains(".query(");
    let req_queries = src.contains(".queries(");
    let req_header = imp_f.req_header || src.contains(".header(");
    let req_body = src.contains(".json(")
        || src.contains(".text(")
        || src.contains(".arrayBuffer(")
        || src.contains(".blob(")
        || src.contains(".formData(");
    let req_parse_body = src.contains(".parseBody(");
    let req_validated =
        src.contains(".valid(") || src.contains(".addValidatedData(") || src.contains("bodyCache");
    let req_route_meta = src.contains(".routePath") || src.contains(".matchedRoutes");
    let needs_request = imp_f.needs_request
        || src.contains(".req")
        || src.contains(".param(")
        || req_parse_body
        || req_validated
        || req_route_meta;

    let ctx_header_merge = imp_f.ctx_header_merge
        || !app.middlewares.is_empty()
        || src.contains(".header(")
        || src.contains(".res")
        || src.contains(".newResponse(");
    let ctx_var = imp_f.ctx_var || src.contains(".set(") || src.contains(".get(") || src.contains(".var");
    let ctx_json = src.contains(".json(");
    let ctx_body = imp_f.ctx_body || src.contains(".body(");
    let ctx_redirect = src.contains(".redirect(");
    let ctx_new_response = imp_f.ctx_new_response || src.contains(".newResponse(");
    let ctx_not_found = src.contains(".notFound(");
    let ctx_render = imp_f.ctx_render
        || src.contains(".render(")
        || src.contains(".setRenderer(")
        || src.contains(".setLayout(")
        || src.contains(".getLayout(");
    let ctx_html = imp_f.ctx_html || src.contains(".html(") || ctx_render;
    let ctx_text = true; // default notFound / onError use c.text()

    RuntimeFeatures {
        needs_context: true,
        needs_request,
        req_param,
        req_query,
        req_queries,
        req_header,
        req_body,
        req_parse_body,
        req_validated,
        req_route_meta,
        ctx_header_merge,
        ctx_var,
        ctx_text,
        ctx_json,
        ctx_html,
        ctx_body,
        ctx_redirect,
        ctx_new_response,
        ctx_not_found,
        ctx_render,
        needs_json_const: needs_json_const || ctx_json,
        needs_html_const: needs_html_const || ctx_html,
        needs_jstr,
        needs_jstr_n: false,
        needs_jstr_dec,
        needs_jnum,
        needs_jkv,
        needs_jkv_t: false,
        needs_jcat: false,
        needs_hesc,
        needs_hesc_dec,
        needs_hchild,
        needs_hattr: false,
        needs_hmap,
        inline_char_classes,
        needs_query_helper,
        needs_queries_helper,
        needs_query_all_helper,
        needs_queries_all_helper,
        needs_hdr_dyn_helper: false,
        needs_query_dyn_helper: false,
        needs_queries_dyn_helper: false,
        needs_cookie_dyn_helper: false,
        needs_parse_body_helper,
        needs_query_val_helper: false,
        needs_query_obj_helper,
        needs_cookie_helper,
        needs_cookie_obj_helper,
        needs_signed_cookie_helper: false,
        needs_stream_helper: false,
        needs_sse_stream_helper: false,
        needs_runtime_key_helper: false,
        needs_env_helper: false,
        needs_proxy_helper: false,
        needs_accepts_helper: false,
        needs_body_limit_helper: false,
        needs_logger_helper: false,
        needs_timeout_helper: false,
        needs_timing_simple_helper: false,
        needs_timing_metrics_helper: false,
        needs_etag_match_helper: false,
        needs_etag_helper: false,
        needs_compress_helper: false,
        needs_cache_helper: false,
        needs_cache_warn: false,
        needs_mount_helper: false,
        needs_jwt_helper: false,
        needs_jwk_helper: false,
        needs_pretty_json_helper: false,
        needs_language_helper: false,
        needs_ip4_helper: false,
        needs_no_ectx_helper: false,
        needs_basic_creds_helper: false,
        needs_res_hdr_helper: false,
        needs_zval_hdr_helper: false,
        needs_zval_form_helper: false,
        needs_dh_val_helper: false,
        needs_dh_resp_helper: false,
        needs_dec_path: false,
        needs_compose,
        needs_compose2,
        needs_single,
        needs_head_helper: has_head_auto,
        needs_fetch_try: true,
    }
}

fn route_dummy_params(route: &RouteEntry) -> Vec<TrieParam> {
    let mut out = Vec::new();
    for seg in &route.path.segments {
        match seg {
            PathSegment::Param { name, regex, .. } => {
                let safe_raw = regex.as_deref().is_some_and(is_safe_raw_regex);
                out.push(TrieParam {
                    name: name.clone(),
                    expr: "__s".to_string(),
                    safe_raw,
                });
            }
            PathSegment::Compound {
                param_names,
                param_regexes,
                ..
            } => {
                for (idx, name) in param_names.iter().enumerate() {
                    let safe_raw = param_regexes
                        .get(idx)
                        .and_then(|r| r.as_deref())
                        .is_some_and(is_safe_raw_regex);
                    out.push(TrieParam {
                        name: name.clone(),
                        expr: "__s".to_string(),
                        safe_raw,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

fn diagnose_middleware_fallback(js_code: Option<&str>, id: &str) -> String {
    let Some(code) = js_code else {
        return format!("references external middleware `{id}` (not statically fusable)");
    };
    if code.contains(".res") {
        return "middleware reads or mutates `c.res` directly".to_string();
    }
    if code.contains(".finalized") {
        return "middleware inspects `c.finalized`".to_string();
    }
    if code.contains("next()") {
        if code.contains("try") || code.contains("catch") {
            return "middleware wraps `next()` in try/catch".to_string();
        }
        return "custom middleware uses dynamic Context or post-`next()` logic".to_string();
    }
    "middleware factory or expression is not statically fusable".to_string()
}

fn diagnose_handler_fallback(js_code: Option<&str>, id: &str) -> String {
    let Some(code) = js_code else {
        return format!("references external handler `{id}`");
    };
    if code.contains(".res") {
        return "handler reads or mutates `c.res` directly".to_string();
    }
    if code.contains(".finalized") {
        return "handler inspects `c.finalized`".to_string();
    }
    if code.contains(".error") {
        return "handler accesses `c.error`".to_string();
    }
    if code.contains(".render(") || code.contains(".setRenderer(") {
        return "handler uses `c.render()` without a statically fused JSX renderer".to_string();
    }
    if code.contains(".get(") || code.contains(".var.") {
        return "handler reads an unpromoted `c.get()` / `c.var` variable".to_string();
    }
    if code.contains(".set(") {
        return "handler calls `c.set()` with a dynamic key or unsupported expression".to_string();
    }
    if code.contains("stream(") || code.contains("streamText(") || code.contains("streamSSE(") {
        return "handler uses streaming response helper with unsupported Context usage".to_string();
    }
    if code.contains(".notFound()") {
        return "handler calls `c.notFound()` with unfused middlewares or custom handler".to_string();
    }
    if code.contains("while ") || code.contains("while(") || code.contains("do {") {
        return "handler uses loop or control flow with unsupported Context operations".to_string();
    }
    "handler uses unsupported Context expression or control flow".to_string()
}

fn diagnose_route_fallback(
    chain: &[String],
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
) -> String {
    if chain.is_empty() {
        return "empty handler chain".to_string();
    }
    let mw_ids = &chain[..chain.len() - 1];
    for mw_id in mw_ids {
        let code = handler_code_map.get(mw_id.as_str()).map(String::as_str);
        match code {
            None => return diagnose_middleware_fallback(None, mw_id),
            Some(c) => {
                if extract_static_header_middleware(c, official_mw).is_none()
                    && jsx_aot::extract_jsx_renderer_middleware(c, jsx_ctx).is_none()
                {
                    return diagnose_middleware_fallback(Some(c), mw_id);
                }
            }
        }
    }
    let last_id = chain.last().unwrap();
    let last_code = handler_code_map.get(last_id.as_str()).map(String::as_str);
    if last_code.is_none() {
        return diagnose_handler_fallback(None, last_id);
    }
    if mw_ids.len() > 1 {
        let mws: Vec<_> = mw_ids
            .iter()
            .filter_map(|id| {
                handler_code_map
                    .get(id.as_str())
                    .and_then(|c| extract_static_header_middleware(c, official_mw))
            })
            .collect();
        let total_request_ids: usize = mws.iter().map(|m| m.request_ids.len()).sum();
        let total_loggers: usize = mws.iter().map(|m| m.loggers.len()).sum();
        let total_timings: usize = mws.iter().map(|m| m.timings.len()).sum();
        let total_etags: usize = mws.iter().map(|m| m.etags.len()).sum();
        let total_compresses: usize = mws.iter().map(|m| m.compresses.len()).sum();
        let total_pretty_jsons: usize = mws.iter().map(|m| m.pretty_jsons.len()).sum();
        let total_caches: usize = mws.iter().map(|m| m.caches.len()).sum();
        let total_language_detectors: usize =
            mws.iter().map(|m| m.language_detectors.len()).sum();
        let total_method_not_alloweds =
            mws.iter().filter(|m| m.has_method_not_allowed).count();
        let post_positions: Vec<usize> = [
            mws.iter().position(|m| !m.loggers.is_empty()),
            mws.iter().position(|m| !m.timings.is_empty()),
            mws.iter().position(|m| !m.etags.is_empty()),
            mws.iter().position(|m| !m.compresses.is_empty()),
            mws.iter().position(|m| !m.pretty_jsons.is_empty()),
            mws.iter().position(|m| !m.caches.is_empty()),
        ]
        .into_iter()
        .flatten()
        .collect();
        let has_interleaved_guard = if post_positions.len() >= 2 {
            let lo = *post_positions.iter().min().unwrap();
            let hi = *post_positions.iter().max().unwrap();
            mws[lo + 1..hi].iter().any(|m| {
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
                    || m.has_async_some_guard()
                    || !m.mounts.is_empty()
            })
        } else {
            false
        };
        let has_conflict = total_request_ids > 1
            || total_loggers > 1
            || total_timings > 1
            || total_etags > 1
            || total_compresses > 1
            || total_pretty_jsons > 1
            || total_caches > 1
            || total_language_detectors > 1
            || total_method_not_alloweds > 1
            || has_interleaved_guard
            || (total_caches > 0
                && (total_loggers > 0
                    || total_timings > 0
                    || total_etags > 0
                    || total_compresses > 0
                    || total_pretty_jsons > 0
                    || mws.iter().any(|m| !m.timeouts.is_empty())));
        if has_conflict {
            return "middleware combination requires runtime Context composition".to_string();
        }
    }
    diagnose_handler_fallback(last_code, last_id)
}

struct RouteDispatchBranch {
    chain: Vec<String>,
    allow_non_options: bool,
    route_handler_ids: HashSet<String>,
}

fn resolve_route_dispatch_branches(app: &AppIR) -> Vec<Vec<RouteDispatchBranch>> {
    use std::collections::BTreeMap;

    let mut static_by_method: BTreeMap<&str, BTreeMap<String, Vec<&RouteEntry>>> = BTreeMap::new();
    let mut dynamic_by_method: BTreeMap<&str, Vec<&RouteEntry>> = BTreeMap::new();
    let mut all_static: BTreeMap<String, Vec<&RouteEntry>> = BTreeMap::new();
    let mut all_dynamic: Vec<&RouteEntry> = Vec::new();

    for route in &app.routes {
        if route.method == HttpMethod::All {
            if route.path.is_static() {
                let key = normalized_static_key(app, &route.path.raw);
                all_static.entry(key).or_default().push(route);
            } else {
                all_dynamic.push(route);
            }
        } else {
            let m = route.method.as_str();
            if route.path.is_static() {
                let key = normalized_static_key(app, &route.path.raw);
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

    let mut methods: Vec<&str> = static_by_method
        .keys()
        .chain(dynamic_by_method.keys())
        .copied()
        .collect();
    methods.sort_unstable();
    methods.dedup();

    let make_branch = |entries: &[&RouteEntry], allow_non_options: bool| -> RouteDispatchBranch {
        let chain = build_route_chain(app, entries);
        let route_handler_ids = entries
            .iter()
            .flat_map(|r| r.handlers.iter().map(|h| h.id.clone()))
            .collect();
        RouteDispatchBranch {
            chain,
            allow_non_options,
            route_handler_ids,
        }
    };

    let mut per_route = Vec::with_capacity(app.routes.len());
    for route in &app.routes {
        let mut branches = Vec::new();
        if route.method != HttpMethod::All {
            let m = route.method.as_str();
            let allow_non_options = route.method != HttpMethod::Options;
            if route.path.is_static() {
                let key = normalized_static_key(app, &route.path.raw);
                let mut entries: Vec<&RouteEntry> = Vec::new();
                if let Some(list) = static_by_method.get(m).and_then(|map| map.get(&key)) {
                    entries.extend(list.iter().copied());
                }
                if let Some(list) = all_static.get(&key) {
                    entries.extend(list.iter().copied());
                }
                branches.push(make_branch(&entries, allow_non_options));
            } else {
                let mut merged_dyn: Vec<&RouteEntry> = Vec::new();
                if let Some(list) = dynamic_by_method.get(m) {
                    merged_dyn.extend(list.iter().copied());
                }
                merged_dyn.extend(all_dynamic.iter().copied());
                merged_dyn.sort_by_key(|r| r.order);
                let target_slash = app.strict && route.path.has_trailing_slash;
                let entries: Vec<&RouteEntry> = merged_dyn
                    .into_iter()
                    .filter(|r| {
                        r.path.segments == route.path.segments
                            && (app.strict && r.path.has_trailing_slash) == target_slash
                    })
                    .collect();
                branches.push(make_branch(&entries, allow_non_options));
            }
        } else if route.path.is_static() {
            let key = normalized_static_key(app, &route.path.raw);
            if let Some(def_entries) = all_static.get(&key) {
                branches.push(make_branch(def_entries, false));
            }
            for &m in &methods {
                let mut entries: Vec<&RouteEntry> = Vec::new();
                if let Some(list) = static_by_method.get(m).and_then(|map| map.get(&key)) {
                    entries.extend(list.iter().copied());
                }
                if let Some(list) = all_static.get(&key) {
                    entries.extend(list.iter().copied());
                }
                branches.push(make_branch(&entries, m != "OPTIONS"));
            }
        } else {
            let mut sorted_all = all_dynamic.clone();
            sorted_all.sort_by_key(|r| r.order);
            let target_slash = app.strict && route.path.has_trailing_slash;
            let def_entries: Vec<&RouteEntry> = sorted_all
                .into_iter()
                .filter(|r| {
                    r.path.segments == route.path.segments
                        && (app.strict && r.path.has_trailing_slash) == target_slash
                })
                .collect();
            branches.push(make_branch(&def_entries, false));
            for &m in &methods {
                let mut merged_dyn: Vec<&RouteEntry> = Vec::new();
                if let Some(list) = dynamic_by_method.get(m) {
                    merged_dyn.extend(list.iter().copied());
                }
                merged_dyn.extend(all_dynamic.iter().copied());
                merged_dyn.sort_by_key(|r| r.order);
                let entries: Vec<&RouteEntry> = merged_dyn
                    .into_iter()
                    .filter(|r| {
                        r.path.segments == route.path.segments
                            && (app.strict && r.path.has_trailing_slash) == target_slash
                    })
                    .collect();
                branches.push(make_branch(&entries, m != "OPTIONS"));
            }
        }
        per_route.push(branches);
    }
    per_route
}

/// Collect handler IDs that are ONLY used in Zero-Context inlined / fused routes,
/// so their `const __h_N = ...;` declarations can be omitted completely,
/// and build the per-route / per-middleware `OptimizationReport` in the same pass.
pub(super) fn analyze_inlined_handlers_and_report(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    jsx_ctx: &JsxContext,
) -> (HashSet<String>, crate::OptimizationReport) {
    let official_mw = collect_official_mw_bindings(app);
    let fuse_404_mw = can_fuse_404_middlewares(app, handler_code_map, &official_mw, jsx_ctx)
        || super::dispatch_not_found::can_emit_unified_404_middlewares(
            app,
            handler_code_map,
            &official_mw,
            jsx_ctx,
        );
    let disjoint_404_orders = if fuse_404_mw {
        Disjoint404Plan::default()
    } else {
        find_disjoint_fusable_404_mws(app, handler_code_map, &official_mw, jsx_ctx)
    };
    let all_404_fused = fuse_404_mw
        || (!disjoint_404_orders.is_empty()
            && app
                .middlewares
                .iter()
                .filter(|mw| mw.path.raw != "*" && mw.path.raw != "/*")
                .all(|mw| disjoint_404_orders.contains(mw.order)));
    let mut used_directly = HashSet::<String>::new();
    let mut inlined_ids = HashSet::<String>::new();

    let mut mw_reports = Vec::with_capacity(app.middlewares.len());
    let mut fused_mw_count = 0usize;
    for mw in &app.middlewares {
        let mut mw_fusable = true;
        let mut mw_reason: Option<String> = None;
        for h in &mw.handlers {
            if all_404_fused || disjoint_404_orders.contains(mw.order) {
                inlined_ids.insert(h.id.clone());
            } else {
                used_directly.insert(h.id.clone());
            }
            if mw_fusable {
                let code = handler_code_map.get(h.id.as_str()).map(String::as_str);
                let ok = code.is_some_and(|c| {
                    extract_static_header_middleware(c, &official_mw).is_some()
                        || jsx_aot::extract_jsx_renderer_middleware(c, jsx_ctx).is_some()
                });
                if !ok {
                    mw_fusable = false;
                    mw_reason = Some(diagnose_middleware_fallback(code, &h.id));
                }
            }
        }
        if mw_fusable {
            fused_mw_count += 1;
        }
        mw_reports.push(crate::MiddlewareReport {
            order: mw.order,
            path: mw.path.raw.clone(),
            fused: mw_fusable,
            fallback_reason: mw_reason,
        });
    }
    let inlined_oe_opt = can_inline_on_error(app, jsx_ctx);
    let inlined_oe_for_throw = inlined_oe_opt.as_ref();
    let inlined_nf_for_call = can_inline_not_found_for_explicit_call(app, jsx_ctx);
    let mut has_non_inlined_route = false;
    let mut route_reports = Vec::with_capacity(app.routes.len());
    let mut zero_ctx_routes = 0usize;
    let dispatch_branches = resolve_route_dispatch_branches(app);
    for (route, branches) in app.routes.iter().zip(dispatch_branches.iter()) {
        let dummy_params = route_dummy_params(route);
        let mut all_branches_inlined = !branches.is_empty();
        let mut any_async = false;
        let mut primary_mw_count = 0usize;
        let mut first_fail_reason: Option<String> = None;

        for (b_idx, branch) in branches.iter().enumerate() {
            let inlined_opt = try_inline_chain(
                &branch.chain,
                &dummy_params,
                branch.allow_non_options,
                handler_code_map,
                &official_mw,
                jsx_ctx,
                Some(route.path.raw.as_str()),
                inlined_oe_for_throw,
                inlined_nf_for_call.as_ref(),
            );
            if let Some((inlined, _mws)) = inlined_opt {
                if b_idx == 0 {
                    primary_mw_count = branch
                        .chain
                        .iter()
                        .filter(|id| !branch.route_handler_ids.contains(id.as_str()))
                        .count();
                }
                if inlined.is_async {
                    any_async = true;
                }
                for id in &branch.chain {
                    inlined_ids.insert(id.clone());
                }
            } else {
                all_branches_inlined = false;
                if first_fail_reason.is_none() {
                    first_fail_reason = Some(diagnose_route_fallback(
                        &branch.chain,
                        handler_code_map,
                        &official_mw,
                        jsx_ctx,
                    ));
                }
                for id in &branch.chain {
                    used_directly.insert(id.clone());
                }
            }
        }

        if all_branches_inlined {
            for h in &route.handlers {
                inlined_ids.insert(h.id.clone());
            }
            zero_ctx_routes += 1;
            route_reports.push(crate::RouteReport {
                order: route.order,
                method: route.method.as_str().to_string(),
                path: route.path.raw.clone(),
                is_static: route.path.is_static(),
                zero_context: true,
                is_async: any_async,
                fused_middlewares: primary_mw_count,
                fallback_reason: None,
            });
        } else {
            has_non_inlined_route = true;
            route_reports.push(crate::RouteReport {
                order: route.order,
                method: route.method.as_str().to_string(),
                path: route.path.raw.clone(),
                is_static: route.path.is_static(),
                zero_context: false,
                is_async: false,
                fused_middlewares: 0,
                fallback_reason: Some(
                    first_fail_reason.unwrap_or_else(|| "empty handler chain".to_string()),
                ),
            });
        }
    }

    if let Some(oe) = &app.on_error {
        if !has_non_inlined_route
            && app.dynamic_stmts.is_empty()
            && (app.middlewares.is_empty() || all_404_fused)
            && inlined_oe_opt.is_some()
        {
            inlined_ids.insert(oe.id.clone());
        } else {
            used_directly.insert(oe.id.clone());
        }
    }
    for se in &app.sub_on_errors {
        used_directly.insert(se.id.clone());
    }

    if let Some(nf) = &app.not_found {
        if !has_non_inlined_route
            && app.dynamic_stmts.is_empty()
            && (app.middlewares.is_empty() || all_404_fused)
            && can_inline_not_found_body(app, jsx_ctx).is_some()
        {
            inlined_ids.insert(nf.id.clone());
        } else {
            used_directly.insert(nf.id.clone());
        }
    }

    let inlined_only = inlined_ids
        .into_iter()
        .filter(|id| !used_directly.contains(id))
        .collect();
    let total_routes = route_reports.len();
    let report = crate::OptimizationReport {
        total_routes,
        zero_context_routes: zero_ctx_routes,
        context_fallback_routes: total_routes - zero_ctx_routes,
        total_middlewares: mw_reports.len(),
        fused_middlewares: fused_mw_count,
        context_eliminated: false,
        pruned_imports: 0,
        output_bytes: 0,
        routes: route_reports,
        middlewares: mw_reports,
    };
    (inlined_only, report)
}

#[derive(Default)]
struct KnownImportFeatures {
    needs_request: bool,
    req_header: bool,
    ctx_header_merge: bool,
    ctx_var: bool,
    ctx_body: bool,
    ctx_new_response: bool,
    ctx_render: bool,
    ctx_html: bool,
}

fn extract_import_source(imp: &str) -> Option<&str> {
    let trimmed = imp.trim().trim_end_matches(';').trim_end();
    let quote = trimmed.as_bytes().last().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let without_end = &trimmed[..trimmed.len() - 1];
    let start = without_end.rfind(quote as char)?;
    Some(&without_end[start + 1..])
}

fn apply_known_import_features(imp: &str, f: &mut KnownImportFeatures) -> bool {
    let Some(src) = extract_import_source(imp) else {
        return false;
    };
    match src {
        "zod"
        | "hono/http-exception"
        | "hono/timeout"
        | "hono/jsx"
        | "hono/jsx/jsx-runtime"
        | "hono/jsx/jsx-dev-runtime"
        | "hono/html" => true,
        "hono/powered-by" | "hono/secure-headers" => {
            f.ctx_header_merge = true;
            true
        }
        "hono/etag" | "hono/compress" | "hono/bearer-auth" | "hono/basic-auth" | "hono/csrf" => {
            f.needs_request = true;
            f.req_header = true;
            f.ctx_header_merge = true;
            true
        }
        "hono/cors" => {
            f.needs_request = true;
            f.req_header = true;
            f.ctx_header_merge = true;
            f.ctx_body = true;
            true
        }
        "hono/logger" | "hono/body-limit" => {
            f.needs_request = true;
            true
        }
        "hono/timing" => {
            f.ctx_var = true;
            f.ctx_header_merge = true;
            true
        }
        "hono/jwt" | "hono/request-id" => {
            f.needs_request = true;
            f.req_header = true;
            f.ctx_var = true;
            f.ctx_header_merge = true;
            true
        }
        "hono/streaming" => {
            f.needs_request = true;
            f.ctx_header_merge = true;
            f.ctx_new_response = true;
            true
        }
        "hono/cookie" => {
            f.needs_request = true;
            f.ctx_header_merge = true;
            true
        }
        "hono/jsx-renderer" => {
            f.ctx_render = true;
            f.ctx_html = true;
            f.ctx_body = true;
            f.ctx_header_merge = true;
            true
        }
        _ => false,
    }
}

pub(super) struct JsxPrunePlan {
    pub(super) skipped_stmt_indices: HashSet<usize>,
    pub(super) skipped_import_indices: HashSet<usize>,
    pub(super) skip_jsx_runtime_import: bool,
    pub(super) skip_jsx_renderer_import: bool,
    pub(super) skip_hono_html_import: bool,
    pub(super) kept_imports: Vec<String>,
}

pub(super) fn compute_jsx_prune_plan(
    app: &AppIR,
    inlined_only: &HashSet<String>,
    jsx_ctx: &JsxContext,
) -> JsxPrunePlan {
    if !jsx_ctx.has_jsx()
        && jsx_ctx.jsx_renderer_ids.is_empty()
        && jsx_ctx.raw_fn_ids.is_empty()
        && app.passthrough_imports.is_empty()
    {
        return JsxPrunePlan {
            skipped_stmt_indices: HashSet::new(),
            skipped_import_indices: HashSet::new(),
            skip_jsx_runtime_import: false,
            skip_jsx_renderer_import: false,
            skip_hono_html_import: false,
            kept_imports: Vec::new(),
        };
    }

    // Collect all non-inlined code outside of local JSX components
    let comp_indices: HashSet<usize> = jsx_ctx.components.values().map(|c| c.stmt_index).collect();
    let mut active_code = String::new();
    for (idx, stmt) in app.passthrough_stmts.iter().enumerate() {
        if !comp_indices.contains(&idx) || stmt.trim_start().starts_with("export ") {
            active_code.push_str(stmt);
            active_code.push('\n');
        }
    }
    for scope in &app.module_scopes {
        for s in &scope.stmts {
            active_code.push_str(s);
            active_code.push('\n');
        }
        for h in &scope.handlers {
            if !inlined_only.contains(&h.id) {
                active_code.push_str(&h.js_code);
                active_code.push('\n');
            }
        }
    }
    for mw in &app.middlewares {
        for h in &mw.handlers {
            if !inlined_only.contains(&h.id) {
                active_code.push_str(&h.js_code);
                active_code.push('\n');
            }
        }
    }
    for route in &app.routes {
        for h in &route.handlers {
            if !inlined_only.contains(&h.id)
                || (app.on_error.is_some() && h.js_code.contains("throw"))
            {
                active_code.push_str(&h.js_code);
                active_code.push('\n');
            }
        }
    }
    if let Some(nf) = &app.not_found {
        if !inlined_only.contains(&nf.id) {
            active_code.push_str(&nf.js_code);
            active_code.push('\n');
        }
    }
    if let Some(oe) = &app.on_error {
        // Even when inlined into __pyris_fetch catch blocks, identifiers referenced inside
        // app.onError (e.g. `HTTPException` in `err instanceof HTTPException`) remain live.
        active_code.push_str(&oe.js_code);
        active_code.push('\n');
    }
    for se in &app.sub_on_errors {
        active_code.push_str(&se.js_code);
        active_code.push('\n');
    }
    for s in &app.dynamic_stmts {
        active_code.push_str(s);
        active_code.push('\n');
    }

    // Fixed-point reachability for local JSX components
    let mut live_comps: HashSet<String> = HashSet::new();
    loop {
        let mut changed = false;
        for (name, comp) in &jsx_ctx.components {
            if live_comps.contains(name) || comp.stmt_index >= app.passthrough_stmts.len() {
                continue;
            }
            let stmt = &app.passthrough_stmts[comp.stmt_index];
            if stmt.trim_start().starts_with("export ") || jsx_aot::contains_ident(&active_code, name) {
                live_comps.insert(name.clone());
                active_code.push_str(stmt);
                active_code.push('\n');
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let skipped_stmt_indices: HashSet<usize> = jsx_ctx
        .components
        .iter()
        .filter(|(name, _)| !live_comps.contains(*name))
        .map(|(_, comp)| comp.stmt_index)
        .collect();

    let jsx_runtime_used = jsx_ctx
        .jsx_fns
        .iter()
        .chain(jsx_ctx.fragment_ids.iter())
        .any(|id| jsx_aot::contains_ident(&active_code, id));
    let jsx_renderer_used = jsx_ctx
        .jsx_renderer_ids
        .iter()
        .any(|id| jsx_aot::contains_ident(&active_code, id));
    let hono_html_used = jsx_ctx
        .html_tag_ids
        .iter()
        .chain(jsx_ctx.raw_fn_ids.iter())
        .any(|id| jsx_aot::contains_ident(&active_code, id));

    let skip_jsx_runtime_import = !jsx_ctx.jsx_fns.is_empty() && !jsx_runtime_used;
    let skip_jsx_renderer_import = !jsx_ctx.jsx_renderer_ids.is_empty() && !jsx_renderer_used;
    let skip_hono_html_import =
        (!jsx_ctx.html_tag_ids.is_empty() || !jsx_ctx.raw_fn_ids.is_empty()) && !hono_html_used;

    let mut skipped_import_indices: HashSet<usize> = HashSet::new();
    for (idx, imp) in app.passthrough_imports.iter().enumerate() {
        if jsx_aot::is_prunable_imported_jsx_import(
            imp,
            &jsx_ctx.imported_component_locals,
            &active_code,
        ) || is_prunable_official_mw_import(imp, &active_code)
        {
            skipped_import_indices.insert(idx);
        }
    }

    let kept_imports: Vec<String> = app
        .passthrough_imports
        .iter()
        .enumerate()
        .filter(|(idx, imp)| {
            !(skipped_import_indices.contains(idx)
                || (skip_jsx_runtime_import && jsx_aot::is_jsx_runtime_import(imp))
                || (skip_jsx_renderer_import && jsx_aot::is_jsx_renderer_only_import(imp))
                || (skip_hono_html_import && jsx_aot::is_hono_html_only_import(imp)))
        })
        .map(|(_, imp)| imp.clone())
        .collect();

    JsxPrunePlan {
        skipped_stmt_indices,
        skipped_import_indices,
        skip_jsx_runtime_import,
        skip_jsx_renderer_import,
        skip_hono_html_import,
        kept_imports,
    }
}

fn hono_validator_needs_cookie_obj(hv: &super::middleware_fusion::HonoValidatorGuard) -> bool {
    if hv.target != "cookie" {
        return false;
    }
    let Some(vi) = &hv.value_ident else {
        return false;
    };
    let hv_prefix = "__pyris_hv0_";
    let vn = vi.replace("__PYRIS_MW_", hv_prefix);
    let mut stmts: Vec<String> = Vec::new();
    for step in &hv.steps {
        match step {
            CustomMwStep::LocalConst { ident, expr } => {
                let lid = ident.replace("__PYRIS_MW_", hv_prefix);
                let lexpr = expr.replace("__PYRIS_MW_", hv_prefix);
                stmts.push(format!("const {lid} = {lexpr};"));
            }
            CustomMwStep::Stmt(s) => stmts.push(s.replace("__PYRIS_MW_", hv_prefix)),
            CustomMwStep::Guard { cond, res, .. } => {
                let cjs = cond.replace("__PYRIS_MW_", hv_prefix);
                let rjs = res.body_expr.replace("__PYRIS_MW_", hv_prefix);
                stmts.push(format!("if ({cjs}) return {rjs};"));
            }
            CustomMwStep::SetVar { .. } => return true,
        }
    }
    let ret = hv.return_expr.replace("__PYRIS_MW_", hv_prefix);
    stmts.push(format!("return {ret};"));
    super::dispatch::try_rewrite_validator_static_access(&stmts, &vn, "cookie", hv_prefix, None).is_none()
}
