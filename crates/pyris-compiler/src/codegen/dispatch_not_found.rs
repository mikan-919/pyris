//! 404 Not Found middleware fusion & nested guard codegen extracted from `dispatch`.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ir::AppIR;
use crate::jsx_aot::{self, JsxContext};

use super::FusedHeaderPool;
use super::analysis::{can_inline_not_found_body, can_inline_on_error};
use super::dispatch::*;
use super::dispatch_inlined::emit_inlined_response_with_mws;
use super::dispatch_guards::{
    emit_csrf_guard_js, emit_custom_control_step_js, emit_ip_restriction_guard_js,
    emit_some_guard_js_with_jwt,
};
use super::inliner::{
    InlineKind, InlineResponse, resolve_mw_var_placeholders,
    resolve_mw_var_placeholders_in_response,
};
use super::middleware_fusion::{
    CorsOrigin, CustomMwStep, OfficialMwBindings, StaticHeaderMw,
    extract_static_header_middleware, fuse_static_mws_headers,
};

pub(super) fn emit_sync_404_guards(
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
    if has_guard || !mw_val.pre_dyn.is_empty() {
        let mut custom_skip_decls: Vec<String> = Vec::new();
        let mut custom_skip_stmts: Vec<String> = Vec::new();
        let target: &mut Vec<String> = if mw_val.custom_steps_skip_cond.is_some() {
            &mut custom_skip_stmts
        } else {
            &mut *guards
        };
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
                    target.push(format!("const {local_id} = {local_expr};"));
                }
                CustomMwStep::DestructDecl {
                    is_const,
                    pattern_js,
                    expr,
                    ..
                } => {
                    let kw = if *is_const { "const" } else { "let" };
                    let pat = pattern_js.replace("__PYRIS_MW_", nf_prefix);
                    let val = expr.replace("__PYRIS_MW_", nf_prefix);
                    target.push(format!("{kw} {pat} = {val};"));
                }
                CustomMwStep::Stmt(stmt) => {
                    let stmt_js = stmt.replace("__PYRIS_MW_", nf_prefix);
                    if mw_val.custom_steps_skip_cond.is_some() {
                        if let Some(rest) = stmt_js.strip_prefix("let ") {
                            let local_id = rest
                                .split(|c: char| c == ' ' || c == '=' || c == ';')
                                .next()
                                .unwrap_or("");
                            if local_id.starts_with("__pyris_chd") {
                                custom_skip_decls.push(format!("let {local_id};"));
                                if let Some(eq_idx) = rest.find(" = ") {
                                    let rhs = &rest[eq_idx + 3..];
                                    target.push(format!("{local_id} = {rhs}"));
                                }
                                continue;
                            }
                        }
                    }
                    target.push(stmt_js);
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
                        outer_refs,
                        header_pool,
                        nf_prefix,
                        false,
                    ) {
                        target.push(ctrl_js);
                    }
                }
            }
        }
        if let Some(skip_cond) = &mw_val.custom_steps_skip_cond {
            guards.extend(custom_skip_decls);
            if !custom_skip_stmts.is_empty() {
                let skip_js = skip_cond.replace("__PYRIS_MW_", nf_prefix);
                guards.push(format!(
                    "if (!(({skip_js}) === true)) {{ {} }}",
                    custom_skip_stmts.join(" ")
                ));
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
        guards.push(emit_some_guard_js_with_jwt(
            branches,
            outer_refs,
            header_pool,
            si,
            None,
            &mw_val.some_guard_vars,
            true,
        ));
    }
}

pub(super) fn emit_nested_404_level(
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

fn prepare_mws_for_404(
    static_mws: &mut [StaticHeaderMw],
    mw_route_metas: &[Option<(String, String, String)>],
    base_nf_res: &InlineResponse,
) -> Option<InlineResponse> {
    if static_mws.iter().filter(|m| m.cors.is_some()).count() > 1 {
        return None;
    }
    let mut request_id_count = 0usize;
    let mut promoted_vars: Vec<(String, String)> = Vec::new();
    let mut var_idx = 0usize;
    for (mw_idx, mw) in static_mws.iter_mut().enumerate() {
        promoted_vars.push((
            super::inliner_placeholder::MW_ROUTE_INDEX_SENTINEL.to_string(),
            mw_idx.to_string(),
        ));
        super::inliner_placeholder::push_mw_route_meta_sentinels(
            &mut promoted_vars,
            mw_route_metas.get(mw_idx).and_then(|m| m.as_ref()),
        );
        for rid in &mw.request_ids {
            request_id_count += 1;
            promoted_vars.push(("requestId".to_string(), rid.var_name().to_string()));
        }
        for ld in &mw.language_detectors {
            promoted_vars.push(("language".to_string(), ld.var_name().to_string()));
        }
        for (ji, _) in mw.jwt_auths.iter().enumerate() {
            let var_name = if mw.jwt_auths.len() == 1 {
                format!("__pyris_jwt_{mw_idx}")
            } else {
                format!("__pyris_jwt_{mw_idx}_{ji}")
            };
            promoted_vars.push(("jwtPayload".to_string(), var_name));
        }
        for (si, branches) in mw.some_guards.iter_mut().enumerate() {
            if branches.iter().any(|b| b.has_jwt()) {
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
                b.resolve_placeholders(&promoted_vars, &[]);
            }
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
        for (_, expr, _) in &mut mw.pre_dyn {
            let resolved = resolve_mw_var_placeholders(expr, &promoted_vars, &[]);
            if super::inliner_placeholder::contains_unresolved_mw_route_placeholder(&resolved) {
                return None;
            }
            *expr = resolved.replace("__PYRIS_MW_", &mw_prefix);
        }
        if let Some(cond) = &mut mw.custom_steps_skip_cond {
            *cond = resolve_mw_var_placeholders(cond, &promoted_vars, &[]);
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
                CustomMwStep::DestructDecl {
                    pattern_js, expr, ..
                } => {
                    *pattern_js = resolve_mw_var_placeholders(pattern_js, &promoted_vars, &[]);
                    *expr = resolve_mw_var_placeholders(expr, &promoted_vars, &[]);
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
                    step.resolve_placeholders(&promoted_vars, &[]);
                }
            }
        }
        for cps in &mut mw.custom_post_steps {
            cps.resolve_placeholders(&promoted_vars, &[]);
        }
        if mw.has_unresolved_route_placeholders() {
            return None;
        }
        super::inliner_placeholder::pop_mw_route_sentinels(&mut promoted_vars);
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
            || m.has_async_some_guard()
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
        let has_cors_vary = static_mws
            .iter()
            .any(|m| m.cors.as_ref().is_some_and(|c| !matches!(c.origin, CorsOrigin::Any)));
        let mut combined_pre_dyn: Vec<(String, String, bool)> = Vec::new();
        for (mw_i, mw) in static_mws.iter().enumerate() {
            for (k, v_expr, append) in &mw.pre_dyn {
                if has_cors_vary && k == "vary" {
                    return None;
                }
                if k != "set-cookie" {
                    let overridden = static_mws[mw_i + 1..].iter().any(|later| {
                        later.pre.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                            || later.pre_dyn.iter().any(|(dk, dv, d_app)| {
                                !*d_app && dk == k && !dv.starts_with("__pyris_chd")
                            })
                    }) || static_mws.iter().any(|any_mw| {
                        any_mw.post.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                            || any_mw.post_delete.iter().any(|dk| dk.eq_ignore_ascii_case(k))
                    });
                    if overridden {
                        continue;
                    }
                }
                combined_pre_dyn.push((k.clone(), v_expr.clone(), *append));
            }
        }
        if !combined_pre_dyn.is_empty() {
            if combined_pre_dyn.iter().any(|(k, _, _)| k == "set-cookie") {
                let mut remaining_extra = Vec::with_capacity(nf_res.extra_headers.len());
                for (ek, ev) in nf_res.extra_headers.drain(..) {
                    if ek.eq_ignore_ascii_case("set-cookie") {
                        combined_pre_dyn.push(("set-cookie".to_string(), format!("{ev:?}"), true));
                    } else {
                        remaining_extra.push((ek, ev));
                    }
                }
                nf_res.extra_headers = remaining_extra;
            }
            combined_pre_dyn.append(&mut nf_res.dyn_headers);
            nf_res.dyn_headers = combined_pre_dyn;
        }
    }
    if static_mws.iter().any(|m| {
        !m.jwt_auths.is_empty()
            || m.has_async_some_guard()
            || !m.body_limits.is_empty()
            || m.custom_steps_is_async
            || m.custom_post_is_async
            || m.cors.as_ref().is_some_and(|c| c.origin.is_async())
            || m.csrf_guards.iter().any(|cg| cg.is_async())
    }) {
        nf_res.is_async = true;
    }
    let nf_route_idx_vars = [(
        super::inliner_placeholder::MW_ROUTE_INDEX_SENTINEL.to_string(),
        static_mws.len().saturating_sub(1).to_string(),
    )];
    resolve_mw_var_placeholders_in_response(&mut nf_res, &nf_route_idx_vars, &[]);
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
    let inlined_oe_for_throw = inlined_oe.as_ref();
    emit_unified_404_middlewares(
        &mut scratch,
        app,
        handler_code_map,
        official_mw,
        jsx_ctx,
        &mut dummy_pool,
        "return __pyris_err(err);",
        inlined_oe_for_throw,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_unified_404_middlewares(
    out: &mut String,
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
    header_pool: &mut FusedHeaderPool,
    async_catch: &str,
    inlined_on_error: Option<&InlineResponse>,
    head_aware: bool,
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

    let mut parsed_entries: Vec<(
        &str,
        &[crate::path::ParsedPath],
        Option<(String, String, String)>,
        StaticHeaderMw,
    )> = Vec::new();
    let mut scopes: Vec<&str> = Vec::new();
    for mw in &sorted_mws {
        if mw.handlers.is_empty()
            || !is_simple_static_mw_path(&mw.path.raw)
            || !mw
                .except_paths
                .iter()
                .all(|ep| is_simple_static_mw_path(&ep.raw))
        {
            return false;
        }
        if mw.path.raw != "*" && mw.path.raw != "/*" {
            scopes.push(mw.path.raw.as_str());
        }
        for ep in &mw.except_paths {
            if ep.raw != "*" && ep.raw != "/*" {
                scopes.push(ep.raw.as_str());
            }
        }
        for h in &mw.handlers {
            let Some(mc) = handler_code_map.get(&h.id) else {
                return false;
            };
            if h.id.contains("__c") && mc.contains(".routeIndex") {
                return false;
            }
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
                parsed_entries.push((
                    mw.path.raw.as_str(),
                    mw.except_paths.as_slice(),
                    official_mw.handler_route_meta.get(&h.id).cloned(),
                    m,
                ));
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
        let mut chain_mws: Vec<StaticHeaderMw> = Vec::new();
        let mut chain_metas: Vec<Option<(String, String, String)>> = Vec::new();
        for (p, except_paths, meta, m) in &parsed_entries {
            if mw_path_covers(p, sc)
                && !except_paths.iter().any(|ep| mw_path_covers(&ep.raw, sc))
            {
                chain_metas.push(meta.clone());
                chain_mws.push(m.clone());
            }
        }
        let Some(nf_res) = prepare_mws_for_404(&mut chain_mws, &chain_metas, &base_nf_res) else {
            return false;
        };
        let mut branch_buf = String::new();
        if !emit_inlined_response_with_mws(
            &mut branch_buf,
            "",
            &nf_res,
            &chain_mws,
            &[],
            head_aware,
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

    let mut global_mws: Vec<StaticHeaderMw> = Vec::new();
    let mut global_metas: Vec<Option<(String, String, String)>> = Vec::new();
    for (p, except_paths, meta, m) in &parsed_entries {
        if (*p == "*" || *p == "/*")
            && !except_paths.iter().any(|ep| mw_path_covers(&ep.raw, "*"))
        {
            global_metas.push(meta.clone());
            global_mws.push(m.clone());
        }
    }
    let Some(global_nf_res) = prepare_mws_for_404(&mut global_mws, &global_metas, &base_nf_res)
    else {
        return false;
    };
    if !emit_inlined_response_with_mws(
        &mut staged_out,
        "    ",
        &global_nf_res,
        &global_mws,
        &[],
        head_aware,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::middleware_types::BasicAuthGuard;

    #[test]
    fn emit_sync_404_guards_names_first_and_subsequent_basic_auth_vars_distinctly() {
        let mw = StaticHeaderMw {
            basic_auths: vec![
                BasicAuthGuard {
                    expected_b64: "dTE6cDE=".to_string(),
                    realm: "Area1".to_string(),
                    invalid_message: "Unauthorized".to_string(),
                },
                BasicAuthGuard {
                    expected_b64: "dTI6cDI=".to_string(),
                    realm: "Area2".to_string(),
                    invalid_message: "Unauthorized".to_string(),
                },
            ],
            ..Default::default()
        };
        let mut pool = FusedHeaderPool::default();
        let mut guards = Vec::new();
        emit_sync_404_guards(&mw, &[], "__pyris_nf0_", "__ba0", &mut pool, &mut guards);
        assert_eq!(guards.len(), 2);
        assert!(
            guards[0].starts_with("const __ba0 = request.headers.get(\"authorization\");"),
            "first basicAuth guard (bi == 0) must use base var __ba0, got: {}",
            guards[0]
        );
        assert!(
            guards[1].starts_with("const __ba0_1 = request.headers.get(\"authorization\");"),
            "second basicAuth guard (bi == 1) must use suffixed var __ba0_1, got: {}",
            guards[1]
        );
    }

    #[test]
    fn emit_sync_404_guards_hoists_pre_cond_header_decl_outside_skip_cond() {
        let mw = StaticHeaderMw {
            pre_dyn: vec![("x-nf".to_string(), "__pyris_chd___pyris_nf0_0".to_string(), false)],
            custom_steps: vec![CustomMwStep::Stmt(
                "let __pyris_chd___PYRIS_MW_0 = \"v\";".to_string(),
            )],
            custom_steps_skip_cond: Some("request.headers.get(\"x-skip\") === \"1\"".to_string()),
            ..Default::default()
        };
        let mut pool = FusedHeaderPool::default();
        let mut guards = Vec::new();
        emit_sync_404_guards(&mw, &[], "__pyris_nf0_", "__ba0", &mut pool, &mut guards);
        assert_eq!(
            guards.first().map(String::as_str),
            Some("let __pyris_chd___pyris_nf0_0;"),
            "hoisted pre-cond header decl must appear before skip guard, got: {:?}",
            guards
        );
        assert!(
            guards
                .get(1)
                .is_some_and(|g| g.contains("if (!(") && g.contains("__pyris_chd___pyris_nf0_0 = \"v\";")),
            "skip guard body must assign hoisted __pyris_chd var without re-declaring let, got: {:?}",
            guards
        );
    }
}

