//! Zero-Context 404 middleware fusion & disjoint 404 planning extracted from `analysis.rs`.

use std::collections::{HashMap, HashSet};

use crate::ir::AppIR;
use crate::jsx_aot::{self, JsxContext};

use super::analysis_prune::can_inline_not_found_body;
use super::inliner_types::InlineKind;
use super::middleware_fusion::{OfficialMwBindings, extract_static_header_middleware};
use super::middleware_types::CustomMwStep;

pub(super) fn can_fuse_404_middlewares(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
) -> bool {
    if !app.dynamic_stmts.is_empty() || app.middlewares.is_empty() {
        return false;
    }
    if app.not_found.is_some() {
        let Some(nf) = can_inline_not_found_body(app, jsx_ctx) else {
            return false;
        };
        if nf
            .body_expr
            .contains(super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER)
            || nf.status_expr.as_deref().is_some_and(|s| {
                s.contains(super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER)
            })
        {
            return false;
        }
        if matches!(nf.kind, InlineKind::RawResponse)
            && app.middlewares.iter().any(|mw| {
                mw.handlers.iter().any(|h| {
                    handler_code_map.get(&h.id).is_none_or(|mc| {
                        extract_static_header_middleware(mc, official_mw).is_none_or(|m| {
                            !m.pre.is_empty()
                                || !m.post.is_empty()
                                || !m.post_delete.is_empty()
                                || m.cors.is_some()
                                || !m.request_ids.is_empty()
                        })
                    })
                })
            })
        {
            return false;
        }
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
                        || m.ip_restrictions.iter().any(|ir| ir.is_async())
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
                    if total_request_ids > 1
                        || !super::dispatch::is_simple_static_mw_path(&mw.path.raw)
                        || m.request_ids.iter().any(|r| r.generator_uses_placeholders())
                    {
                        return false;
                    }
                    if !is_global {
                        scoped_rid_paths.push(mw.path.raw.as_str());
                    }
                }
                if m.custom_steps_is_async
                    || m.csrf_guards.iter().any(|cg| cg.is_async())
                    || m.ip_restrictions.iter().any(|ir| ir.is_async())
                    || !m.body_limits.is_empty()
                    || !m.jwt_auths.is_empty()
                    || m.has_async_some_guard()
                    || !m.mounts.is_empty()
                    || m.method_overrides
                        .iter()
                        .any(|mo| matches!(mo.mode, super::middleware_fusion::MethodOverrideMode::Form { .. }))
                {
                    if !super::dispatch::is_simple_static_mw_path(&mw.path.raw) {
                        return false;
                    }
                    has_async_404 = true;
                    if m.custom_steps_is_async
                        || m.csrf_guards.iter().any(|cg| cg.is_async())
                        || m.ip_restrictions.iter().any(|ir| ir.is_async())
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
                    if total_timings > 1
                        || !super::dispatch::is_simple_static_mw_path(&mw.path.raw)
                        || m.timings.iter().any(|tm| tm.callbacks_use_placeholders())
                    {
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
                        || m.caches.iter().any(|ca| ca.callbacks_use_placeholders())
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
                            m.pre_dyn.is_empty()
                                && m.cors.is_none()
                                && m.bearer_tokens.is_empty()
                                && m.basic_auths.is_empty()
                                && m.z_validators.is_empty()
                                && m.hono_validators.is_empty()
                                && m.csrf_guards.is_empty()
                                && m.trailing_slashes.is_empty()
                                && m.body_limits.is_empty()
                                && m.loggers.is_empty()
                                && m.timeouts.is_empty()
                                && m.timings.is_empty()
                                && m.compresses.is_empty()
                                && m.caches.is_empty()
                                && m.mounts.is_empty()
                                && m.jwt_auths.is_empty()
                                && m.ip_restrictions.is_empty()
                                && m.some_guards.is_empty()
                                && m.method_overrides.is_empty()
                                && !m.has_method_not_allowed
                                && m.language_detectors.iter().all(|ld| ld.cache_cookie.is_none())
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
        let mut has_cache = false;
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
                || !m.caches.is_empty()
                || !m.jwt_auths.is_empty()
                || m.has_async_some_guard()
                || m.has_some_guard_user_call()
                || m.custom_steps_is_async
                || m.custom_steps_has_user_call
                || !m.custom_post_steps.is_empty()
                || m.csrf_guards.iter().any(|cg| cg.has_callback())
                || m.ip_restrictions.iter().any(|ir| ir.is_async() || ir.has_user_call())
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
                if overlaps_other
                    || has_timing
                    || m.timings.len() > 1
                    || m.timings.iter().any(|tm| tm.callbacks_use_placeholders())
                {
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
            if !m.caches.is_empty() {
                if overlaps_other
                    || has_cache
                    || m.caches.len() > 1
                    || m.caches.iter().any(|ca| ca.callbacks_use_placeholders())
                {
                    return false;
                }
                has_cache = true;
            }
            if m.cors.is_some() {
                if has_cors {
                    return false;
                }
                has_cors = true;
            }
            if !m.request_ids.is_empty() {
                if has_rid
                    || m.request_ids.len() > 1
                    || m.request_ids.iter().any(|r| r.generator_uses_placeholders())
                {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{HandlerExpr, MiddlewareEntry};

    #[test]
    fn is_nested_mw_path_exact_and_disjoint_static_paths() {
        assert!(is_nested_mw_path("/admin", "/admin"));
        assert!(!is_nested_mw_path("/other", "/admin"));
        assert!(!is_nested_mw_path("/admin/panel", "/admin"));
        assert!(is_nested_mw_path("/api/v1", "/api/*"));
        assert!(is_nested_mw_path("/api", "/api/*"));
        assert!(!is_nested_mw_path("/apiv2", "/api/*"));
    }

    #[test]
    fn find_disjoint_fusable_404_mws_rejects_missing_handler_code() {
        let mut app = AppIR::new("app".to_string());
        app.middlewares.push(MiddlewareEntry {
            path: crate::path::parse_path("/api/*").unwrap(),
            handlers: vec![HandlerExpr {
                id: "__mw_missing".to_string(),
                js_code: "externalMw".to_string(),
                from_module_scope: false,
                form2: None,
            }],
            order: 0,
            base_path: String::new(),
            except_paths: Vec::new(),
        });
        let handler_code_map = HashMap::new();
        let official_mw = OfficialMwBindings::default();
        let jsx_ctx = JsxContext::default();
        let plan = find_disjoint_fusable_404_mws(&app, &handler_code_map, &official_mw, &jsx_ctx);
        assert!(
            plan.is_empty(),
            "middleware missing from handler_code_map must never be marked fusable"
        );
    }
}




