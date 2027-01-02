//! Zero-Context handler chain inlining and fallback chain emission extracted from `dispatch.rs`.

use std::collections::{HashMap, HashSet};

use crate::jsx_aot::{self, JsxContext, JsxRendererMw};
use crate::trie::TrieParam;

use super::ChainPool;
use super::dispatch::{inlined_uses_timing_metrics, is_simple_static_mw_path};
use super::dispatch_guards::mount_strip_len;
use super::inliner::{
    InlineKind, InlineResponse, InlinedStep, resolve_mw_var_placeholders,
    resolve_mw_var_placeholders_in_response, try_inline_dynamic_parts_full,
};
use super::middleware_fusion::{
    CorsOrigin, CustomMwStep, OfficialMwBindings, SomeBranch, StaticHeaderMw,
    extract_static_header_middleware,
};

pub(super) fn build_ctx_ctor(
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

pub(super) fn emit_chain_return(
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
    let last_id = chain.last()?;
    let last_code = handler_code_map.get(last_id)?;
    let form2_spec = official_mw.form2_handlers.get(last_id);
    let mut static_mws = Vec::with_capacity(
        chain.len().saturating_sub(1) + form2_spec.map_or(0, |f| f.mws.len() + 1),
    );
    let mut active_renderer: Option<JsxRendererMw> = None;

    let exact_route_index = !official_mw.has_combine_except_paths
        && !chain.iter().any(|id| id.contains("__c"))
        && form2_spec.is_none();
    let mut mw_route_indices: Vec<Option<usize>> = Vec::with_capacity(
        chain.len().saturating_sub(1) + form2_spec.map_or(0, |f| f.mws.len() + 1),
    );
    let mut mw_route_metas: Vec<Option<(String, String, String)>> = Vec::with_capacity(
        chain.len().saturating_sub(1) + form2_spec.map_or(0, |f| f.mws.len() + 1),
    );
    let mut cors_count = 0usize;
    for (chain_pos, mw_id) in chain[..chain.len().saturating_sub(1)].iter().enumerate() {
        let mw_code = handler_code_map.get(mw_id)?;
        if !exact_route_index && mw_code.contains(".routeIndex") {
            return None;
        }
        if let Some(mut parsed_mw) = extract_static_header_middleware(mw_code, official_mw) {
            parsed_mw.combine_group = mw_id.split_once("__c").map(|(p, _)| p.to_string());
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
            mw_route_indices.push(exact_route_index.then_some(chain_pos));
            mw_route_metas.push(official_mw.handler_route_meta.get(mw_id).cloned());
        } else if let Some(r) = jsx_aot::extract_jsx_renderer_middleware(mw_code, jsx_ctx) {
            if active_renderer.is_some() {
                return None;
            }
            active_renderer = Some(r);
        } else {
            return None;
        }
    }

    let mut form2_http_exc: Option<String> = None;
    if let Some(f2) = form2_spec {
        if official_mw.has_on_error {
            let Some(oe) = inlined_on_error else {
                return None;
            };
            if super::inliner_placeholder::inline_response_contains_token(oe, "instanceof") {
                let Some(cls) = official_mw.http_exception_class.clone() else {
                    return None;
                };
                form2_http_exc = Some(cls);
            }
        }
        for mw_code in &f2.mws {
            if let Some(parsed_mw) = extract_static_header_middleware(mw_code, official_mw) {
                if parsed_mw.cors.is_some() {
                    cors_count += 1;
                    if cors_count > 1 {
                        return None;
                    }
                }
                if !parsed_mw.mounts.is_empty() {
                    return None;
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
        static_mws.push(StaticHeaderMw {
            define_handler_form2: Some(super::define_handler::DefineHandlerForm2Guard {
                inputs: f2.inputs.clone(),
                fn_targets: f2.fn_targets.clone(),
                has_on_error: official_mw.has_on_error,
                http_exc_ident: form2_http_exc.clone(),
            }),
            ..Default::default()
        });
    }

    let mut valid_targets: Vec<String> = Vec::new();
    let mut request_id_count = 0usize;
    let mut promoted_vars: Vec<(String, String)> = Vec::new();
    let mut known_string_vars: Vec<String> = Vec::new();
    let mut var_idx = 0usize;
    for (mw_idx, mw) in static_mws.iter_mut().enumerate() {
        if let Some(Some(ridx)) = mw_route_indices.get(mw_idx) {
            promoted_vars.push((
                super::inliner_placeholder::MW_ROUTE_INDEX_SENTINEL.to_string(),
                ridx.to_string(),
            ));
        }
        super::inliner_placeholder::push_mw_route_meta_sentinels(
            &mut promoted_vars,
            mw_route_metas.get(mw_idx).and_then(|m| m.as_ref()),
        );
        for zv in &mut mw.z_validators {
            if valid_targets.iter().any(|t| t == &zv.target) {
                return None;
            }
            valid_targets.push(zv.target.clone());
            if let Some(hook) = &mut zv.hook {
                for step in &mut hook.steps {
                    match step {
                        CustomMwStep::LocalConst { expr, .. } => {
                            *expr = resolve_mw_var_placeholders(expr, &promoted_vars, params);
                        }
                        CustomMwStep::DestructDecl {
                            pattern_js, expr, ..
                        } => {
                            *pattern_js =
                                resolve_mw_var_placeholders(pattern_js, &promoted_vars, params);
                            *expr = resolve_mw_var_placeholders(expr, &promoted_vars, params);
                        }
                        CustomMwStep::Guard { cond, res, .. } => {
                            *cond = resolve_mw_var_placeholders(cond, &promoted_vars, params);
                            resolve_mw_var_placeholders_in_response(res, &promoted_vars, params);
                        }
                        CustomMwStep::Stmt(stmt) => {
                            *stmt = resolve_mw_var_placeholders(stmt, &promoted_vars, params);
                        }
                        CustomMwStep::SetVar { .. }
                        | CustomMwStep::If { .. }
                        | CustomMwStep::Try { .. }
                        | CustomMwStep::Switch { .. }
                        | CustomMwStep::Loop { .. } => {}
                    }
                }
                if let Some((tail_res, _)) = &mut hook.tail_return {
                    resolve_mw_var_placeholders_in_response(tail_res, &promoted_vars, params);
                }
            }
            promoted_vars.push((
                format!(
                    "{}{}",
                    super::inliner_placeholder::MW_VALID_SENTINEL_PREFIX,
                    zv.target
                ),
                format!("__pyris_valid_{}", zv.target),
            ));
        }
        for hv in &mw.hono_validators {
            if valid_targets.iter().any(|t| t == &hv.target) {
                return None;
            }
            valid_targets.push(hv.target.clone());
            promoted_vars.push((
                format!(
                    "{}{}",
                    super::inliner_placeholder::MW_VALID_SENTINEL_PREFIX,
                    hv.target
                ),
                format!("__pyris_valid_{}", hv.target),
            ));
        }
        if let Some(dh) = &mw.define_handler_form2 {
            for (target, _) in &dh.inputs {
                if target == "body" {
                    for sub in ["json", "form"] {
                        if !valid_targets.iter().any(|t| t == sub) {
                            valid_targets.push(sub.to_string());
                        }
                        promoted_vars.push((
                            format!(
                                "{}{sub}",
                                super::inliner_placeholder::MW_VALID_SENTINEL_PREFIX
                            ),
                            format!("__pyris_valid_{sub}"),
                        ));
                    }
                } else {
                    if !valid_targets.iter().any(|t| t == target) {
                        valid_targets.push(target.clone());
                    }
                    promoted_vars.push((
                        format!(
                            "{}{target}",
                            super::inliner_placeholder::MW_VALID_SENTINEL_PREFIX
                        ),
                        format!("__pyris_valid_{target}"),
                    ));
                }
            }
        }
        for rid in &mut mw.request_ids {
            if let Some(cb) = &mut rid.generator_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
            request_id_count += 1;
            promoted_vars.push(("requestId".to_string(), rid.var_name().to_string()));
        }
        for ca in &mut mw.caches {
            if let Some(cb) = &mut ca.cache_name_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
            if let Some(cb) = &mut ca.key_generator_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
        }
        for tm in &mut mw.timings {
            if let Some(cb) = &mut tm.enabled_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
            if let Some(cb) = &mut tm.cross_origin_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
        }
        for ld in &mw.language_detectors {
            promoted_vars.push(("language".to_string(), ld.var_name().to_string()));
            if ld.skip_cond.is_none() {
                known_string_vars.push("__pyris_lang".to_string());
            }
        }
        let jwt_len = mw.jwt_auths.len();
        for (ji, jg) in mw.jwt_auths.iter_mut().enumerate() {
            jg.resolve_placeholders(&promoted_vars, params);
            let var_name = if jwt_len == 1 {
                format!("__pyris_jwt_{mw_idx}")
            } else {
                format!("__pyris_jwt_{mw_idx}_{ji}")
            };
            promoted_vars.push(("jwtPayload".to_string(), var_name));
        }
        for (si, branches) in mw.some_guards.iter_mut().enumerate() {
            if branches.iter().any(SomeBranch::has_jwt) {
                promoted_vars.push((
                    "jwtPayload".to_string(),
                    format!("__pyris_sjwt_{mw_idx}_{si}"),
                ));
            }
            let mut sv_keys: Vec<String> = Vec::new();
            for b in branches.iter() {
                b.collect_set_var_keys(&mut sv_keys);
            }
            for key in sv_keys {
                if !mw.some_guard_vars.iter().any(|(k, _, _)| k == &key) {
                    let prev_expr = promoted_vars
                        .iter()
                        .rev()
                        .find(|(k, _)| k == &key)
                        .map(|(_, v)| v.clone());
                    let var_name = format!("__pyris_var_{var_idx}");
                    var_idx += 1;
                    mw.some_guard_vars
                        .push((key.clone(), var_name.clone(), prev_expr));
                    promoted_vars.push((key, var_name));
                }
            }
            for b in branches.iter_mut() {
                b.resolve_placeholders(&promoted_vars, params);
            }
        }
        let mw_prefix = format!("__pyris_m{mw_idx}_");
        let mut mw_known_strings: HashSet<String> = HashSet::new();
        let mut mw_const_strings: HashMap<String, String> = HashMap::new();
        let mut mw_local_consts: HashSet<String> = HashSet::new();
        if let Some(cm) = mw.cors.as_mut() {
            if let CorsOrigin::Dynamic { expr_js, .. } = &mut cm.origin {
                *expr_js = resolve_mw_var_placeholders(expr_js, &promoted_vars, params);
            }
            if let Some(cb) = &mut cm.allow_methods_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
        }
        for cg in &mut mw.csrf_guards {
            if let Some(cb) = &mut cg.origin_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
            if let Some(cb) = &mut cg.sec_fetch_site_cb {
                cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, &promoted_vars, params);
            }
        }
        for bl in &mut mw.body_limits {
            if let Some(oe) = &mut bl.on_error {
                resolve_mw_var_placeholders_in_response(&mut oe.res, &promoted_vars, params);
            }
        }
        for ir in &mut mw.ip_restrictions {
            if let Some(oe) = &mut ir.on_error {
                resolve_mw_var_placeholders_in_response(&mut oe.res, &promoted_vars, params);
            }
        }
        for to in &mut mw.timeouts {
            if let Some(ex) = &mut to.custom_exception {
                resolve_mw_var_placeholders_in_response(&mut ex.res, &promoted_vars, params);
            }
        }
        for (_, expr, _) in &mut mw.pre_dyn {
            let resolved = resolve_mw_var_placeholders(expr, &promoted_vars, params);
            if super::inliner_placeholder::contains_unresolved_mw_route_placeholder(&resolved) {
                return None;
            }
            *expr = resolved.replace("__PYRIS_MW_", &mw_prefix);
        }
        if let Some(cond) = &mut mw.custom_steps_skip_cond {
            *cond = resolve_mw_var_placeholders(cond, &promoted_vars, params);
        }
        let has_custom_skip = mw.custom_steps_skip_cond.is_some();
        for (step_idx, step) in mw.custom_steps.iter_mut().enumerate() {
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
                CustomMwStep::DestructDecl {
                    pattern_js, expr, ..
                } => {
                    *pattern_js = resolve_mw_var_placeholders(pattern_js, &promoted_vars, params);
                    *expr = resolve_mw_var_placeholders(expr, &promoted_vars, params);
                }
                CustomMwStep::Guard { cond, res, .. } => {
                    *cond = resolve_mw_var_placeholders(cond, &promoted_vars, params);
                    resolve_mw_var_placeholders_in_response(res, &promoted_vars, params);
                    if let Some((id, lit)) = super::json_aot::extract_guarded_string_eq(cond) {
                        if mw_local_consts.contains(&id) {
                            mw_const_strings.insert(id.clone(), lit);
                            mw_known_strings.insert(id);
                        }
                    }
                }
                CustomMwStep::SetVar { key, expr } => {
                    *expr = resolve_mw_var_placeholders(expr, &promoted_vars, params);
                    let trimmed = expr.trim();
                    if has_custom_skip {
                        if let Some((_, prev_expr)) =
                            promoted_vars.iter().rev().find(|(k, _)| k == key)
                        {
                            mw.custom_steps_skip_inits
                                .push((step_idx, prev_expr.clone()));
                        }
                        let var_name = format!("__pyris_var_{var_idx}");
                        promoted_vars.push((key.clone(), var_name));
                        var_idx += 1;
                    } else if let Some(lit) = mw_const_strings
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
                CustomMwStep::If { .. }
                | CustomMwStep::Try { .. }
                | CustomMwStep::Switch { .. }
                | CustomMwStep::Loop { .. } => {
                    let mut sv_keys: Vec<String> = Vec::new();
                    step.collect_set_var_keys(&mut sv_keys);
                    let mut new_hoisted = Vec::with_capacity(sv_keys.len());
                    for key in sv_keys {
                        let prev_expr = promoted_vars
                            .iter()
                            .rev()
                            .find(|(k, _)| k == &key)
                            .map(|(_, v)| v.clone());
                        let var_name = format!("__pyris_var_{var_idx}");
                        var_idx += 1;
                        new_hoisted.push((key.clone(), var_name.clone(), prev_expr));
                        promoted_vars.push((key, var_name));
                    }
                    if let CustomMwStep::If { hoisted_vars, .. }
                    | CustomMwStep::Try { hoisted_vars, .. }
                    | CustomMwStep::Switch { hoisted_vars, .. }
                    | CustomMwStep::Loop { hoisted_vars, .. } = step
                    {
                        *hoisted_vars = new_hoisted;
                    }
                    step.resolve_placeholders(&promoted_vars, params);
                }
            }
        }
        for cps in &mut mw.custom_post_steps {
            cps.resolve_placeholders(&promoted_vars, params);
        }
        if mw.has_unresolved_route_placeholders() {
            return None;
        }
        super::inliner_placeholder::pop_mw_route_sentinels(&mut promoted_vars);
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
            || m.define_handler_form2
                .as_ref()
                .is_some_and(|dh| !dh.inputs.is_empty())
            || m.custom_steps_is_async
            || m.cors.as_ref().is_some_and(|c| c.origin.is_async())
            || m.csrf_guards.iter().any(|cg| cg.is_async())
            || m.ip_restrictions.iter().any(|ir| ir.is_async())
            || !m.body_limits.is_empty()
            || !m.jwt_auths.is_empty()
            || m.has_async_some_guard()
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
                || m.define_handler_form2.is_some()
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
    let effective_last_code = form2_spec
        .map(|f| f.final_handler_js.as_str())
        .unwrap_or(last_code.as_str());
    let route_index_mode = if exact_route_index {
        super::inliner_types::RouteIndexMode::Exact(chain.len().saturating_sub(1))
    } else {
        super::inliner_types::RouteIndexMode::None
    };
    let mut inlined = try_inline_dynamic_parts_full(
        effective_last_code,
        params,
        jsx_ctx,
        active_renderer.as_ref(),
        &valid_target_strs,
        &promoted_vars,
        &known_string_vars,
        Some(official_mw),
        route_path,
        route_index_mode,
        &matched_routes,
        inlined_not_found,
        Some(false),
        Some("undefined"),
    )?;
    if form2_spec.is_some() && official_mw.has_on_error {
        super::define_handler::mark_dh_resp_throw_on_error(&mut inlined, form2_http_exc.as_deref());
    }
    if super::dispatch_return::mws_have_headers(&static_mws)
        && matches!(inlined.kind, InlineKind::RawResponse)
    {
        return None;
    }
    if inlined_uses_timing_metrics(&inlined) && total_timings == 0 {
        return None;
    }
    if static_mws.iter().any(|m| {
        m.trailing_slashes.iter().any(|ts| !ts.always_redirect)
    }) && (inlined.status == 404
        || super::inliner::steps_any_response(&inlined.steps, &|r| r.status == 404))
    {
        return None;
    }
    if total_method_not_alloweds > 0
        && (inlined.status == 404
            || matches!(inlined.kind, InlineKind::Throw)
            || super::inliner::steps_any_response(&inlined.steps, &|r| r.status == 404))
    {
        return None;
    }
    if super::inliner::contains_throw(&inlined) {
        let has_dyn_hdr_mw = static_mws.iter().any(|m| {
            m.cors.is_some()
                || !m.request_ids.is_empty()
                || m.language_detectors.iter().any(|ld| ld.cache_cookie.is_some())
        });
        let has_static_hdr_mw = static_mws
            .iter()
            .any(|m| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty());
        let has_post_resp_mw = static_mws.iter().any(|m| {
            !m.loggers.is_empty()
                || !m.timings.is_empty()
                || !m.etags.is_empty()
                || !m.compresses.is_empty()
                || !m.caches.is_empty()
                || !m.custom_post_steps.is_empty()
        });
        if has_dyn_hdr_mw
            || has_post_resp_mw
            || (has_static_hdr_mw && inlined_on_error.is_none())
        {
            return None;
        }
    }
    if static_mws.iter().any(|m| !m.pre_dyn.is_empty()) {
        if matches!(
            inlined.kind,
            InlineKind::RawResponse | InlineKind::Throw
        ) || super::inliner::contains_throw(&inlined)
            || !inlined
                .steps
                .iter()
                .all(|st| matches!(st, InlinedStep::Stmt(_)))
        {
            return None;
        }
        if !merge_pre_dyn_headers_with_cors_vary(
            &mut static_mws,
            &mut inlined.extra_headers,
            &mut inlined.dyn_headers,
            true,
        ) {
            return None;
        }
    }
    if static_mws.iter().any(|m| {
        !m.z_validators.is_empty()
            || m.define_handler_form2
                .as_ref()
                .is_some_and(|dh| !dh.inputs.is_empty())
            || !m.jwt_auths.is_empty()
            || m.has_async_some_guard()
            || !m.mounts.is_empty()
            || m.custom_steps_is_async
            || m.custom_post_is_async
            || m.cors.as_ref().is_some_and(|c| c.origin.is_async())
            || m.csrf_guards.iter().any(|cg| cg.is_async())
            || m.ip_restrictions.iter().any(|ir| ir.is_async())
            || m.hono_validators
                .iter()
                .any(|hv| hv.target == "json" || hv.is_async)
    }) {
        inlined.is_async = true;
    }
    Some((inlined, static_mws))
}

pub(super) fn merge_pre_dyn_headers_with_cors_vary(
    static_mws: &mut [StaticHeaderMw],
    target_extra: &mut Vec<(String, String)>,
    target_dyn: &mut Vec<(String, String, bool)>,
    check_handler_override: bool,
) -> bool {
    if !static_mws.iter().any(|m| !m.pre_dyn.is_empty()) {
        return true;
    }
    let has_pre_dyn_vary = static_mws
        .iter()
        .any(|m| m.pre_dyn.iter().any(|(k, _, _)| k == "vary"));
    let has_cors_vary = static_mws
        .iter()
        .any(|m| m.cors.as_ref().is_some_and(|c| !matches!(c.origin, CorsOrigin::Any)));
    let mut deferred_cors_vary_count = 0usize;
    if has_cors_vary && has_pre_dyn_vary {
        let unsafe_vary = static_mws.iter().any(|m| {
            m.cors
                .as_ref()
                .is_some_and(|c| !matches!(c.origin, CorsOrigin::Any) && c.skip_cond.is_some())
                || m.post.iter().any(|(pk, _)| pk.eq_ignore_ascii_case("vary"))
                || m.post_delete.iter().any(|dk| dk.eq_ignore_ascii_case("vary"))
        });
        if unsafe_vary {
            return false;
        }
        for m in static_mws.iter_mut() {
            if let Some(c) = m.cors.as_mut() {
                if !matches!(c.origin, CorsOrigin::Any) && !c.omit_vary {
                    c.omit_vary = true;
                    deferred_cors_vary_count += 1;
                }
            }
        }
    }

    let mut combined_pre_dyn: Vec<(String, String, bool)> = Vec::new();
    for (mw_i, mw) in static_mws.iter().enumerate() {
        for (k, v_expr, append) in &mw.pre_dyn {
            if k != "set-cookie" {
                let overridden_by_later_mw = static_mws[mw_i + 1..].iter().any(|later| {
                    later.pre.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                        || later.pre_dyn.iter().any(|(dk, dv, d_app)| {
                            !*d_app && dk == k && !dv.starts_with("__pyris_chd")
                        })
                }) || static_mws.iter().any(|any_mw| {
                    any_mw.post.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                        || any_mw.post_delete.iter().any(|dk| dk.eq_ignore_ascii_case(k))
                });
                if overridden_by_later_mw {
                    continue;
                }
                if check_handler_override {
                    let overridden_by_handler = target_extra
                        .iter()
                        .any(|(ek, _)| ek.eq_ignore_ascii_case(k))
                        || target_dyn.iter().any(|(dk, dv, app)| {
                            !*app && dk == k && !dv.starts_with("__pyris_chd")
                        });
                    if overridden_by_handler {
                        continue;
                    }
                }
            }
            combined_pre_dyn.push((k.clone(), v_expr.clone(), *append));
        }
    }
    if !combined_pre_dyn.is_empty() {
        // Preserve Hono v5 Set-Cookie ordering: pre-next middleware Set-Cookie headers must
        // appear before static Set-Cookie headers emitted by the route handler (`extra_headers`).
        if combined_pre_dyn.iter().any(|(k, _, _)| k == "set-cookie") {
            let mut remaining_extra = Vec::with_capacity(target_extra.len());
            for (ek, ev) in target_extra.drain(..) {
                if ek.eq_ignore_ascii_case("set-cookie") {
                    combined_pre_dyn.push(("set-cookie".to_string(), format!("{ev:?}"), true));
                } else {
                    remaining_extra.push((ek, ev));
                }
            }
            *target_extra = remaining_extra;
        }
        combined_pre_dyn.append(target_dyn);
        *target_dyn = combined_pre_dyn;
    }
    for _ in 0..deferred_cors_vary_count {
        target_dyn.push(("vary".to_string(), "\"Origin\"".to_string(), true));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ctx_ctor_omits_params_when_req_param_is_false() {
        let params = vec![TrieParam {
            name: "id".to_string(),
            expr: "p0".to_string(),
            safe_raw: true,
        }];
        let ctor_no_param = build_ctx_ctor(false, false, None, &params);
        assert_eq!(
            ctor_no_param,
            "new __PyrisContext(request, pathname, env, executionCtx)"
        );
        let ctor_with_param = build_ctx_ctor(false, true, None, &params);
        assert_eq!(
            ctor_with_param,
            "new __PyrisContext(request, pathname, env, executionCtx, { \"id\": p0 })"
        );
    }
}


