//! Inlined Zero-Context route & middleware chain codegen extracted from `dispatch.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::trie::TrieParam;

use super::FusedHeaderPool;
use super::dispatch_cors::emit_cors_preflight_return_ex;
use super::dispatch_guards::{
    emit_csrf_guard_js_with_ret, emit_custom_control_step_js, emit_ip_restriction_guard_js, emit_jwt_guard_parts,
    emit_method_override_guard_parts, emit_mount_guard_js, emit_plain_text_status_hdr,
    emit_request_id_stmt, emit_some_guard_js_with_jwt,
    emit_trailing_slash_guard_js,
};
use super::dispatch_helpers::{
    can_inline_header_const_into_next_guard, compute_const_folded_setvars, emit_fast_decode,
    emit_logger_pre_stmt, emit_timing_setup_and_finish, format_cache_call_args,
    inlined_uses_timing_metrics, strip_header_nullish_undef, try_rewrite_validator_static_access,
};
use super::dispatch_return::{
    build_inlined_return_stmt, emit_custom_guard_return, emit_language_detect_stmt,
};
use super::inliner::{
    InlineKind, InlineResponse, InlinedStep, steps_any_response, steps_have_early_return,
};
use super::middleware_fusion::{
    CacheMw, CompressMw, CorsOrigin, CustomMwStep, CustomPostStep, EtagMw, LoggerMw, PrettyJsonMw,
    SomeBranch, StaticHeaderMw, TimingMw,
};
use super::middleware_types::sha1_hex;

pub(super) fn emit_inlined_steps(
    steps: &[InlinedStep],
    mws: &[StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    inlined_on_error: Option<&InlineResponse>,
) -> Option<Vec<String>> {
    let mut step_stmts = Vec::with_capacity(steps.len());
    for step in steps {
        match step {
            InlinedStep::Stmt(s) => step_stmts.push(s.clone()),
            InlinedStep::EarlyReturn(er) => {
                let er_ret = build_inlined_return_stmt(
                    &er.res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                let mut er_parts = er.stmts.clone();
                er_parts.extend(er.res.preamble.iter().cloned());
                if er.cond.is_empty() {
                    if er_parts.is_empty() {
                        step_stmts.push(er_ret);
                    } else {
                        step_stmts.push(format!("{{ {} {er_ret} }}", er_parts.join(" ")));
                    }
                } else if er_parts.is_empty() {
                    step_stmts.push(format!("if ({}) {er_ret}", er.cond));
                } else {
                    step_stmts.push(format!(
                        "if ({}) {{ {} {er_ret} }}",
                        er.cond,
                        er_parts.join(" ")
                    ));
                }
            }
            InlinedStep::TryReturn {
                stmts,
                res,
                catch_var,
            } => {
                let try_ret = build_inlined_return_stmt(
                    res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                let mut try_parts = stmts.clone();
                try_parts.extend(res.preamble.iter().cloned());
                let body = if try_parts.is_empty() {
                    try_ret
                } else {
                    format!("{} {try_ret}", try_parts.join(" "))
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
                let catch_ret = build_inlined_return_stmt(
                    res,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                let try_body = stmts.join(" ");
                let mut catch_parts = catch_stmts.clone();
                catch_parts.extend(res.preamble.iter().cloned());
                let catch_body = if catch_parts.is_empty() {
                    catch_ret
                } else {
                    format!("{} {catch_ret}", catch_parts.join(" "))
                };
                if let Some(cv) = catch_var {
                    step_stmts.push(format!(
                        "try {{ {try_body} }} catch ({cv}) {{ {catch_body} }}"
                    ));
                } else {
                    step_stmts.push(format!("try {{ {try_body} }} catch {{ {catch_body} }}"));
                }
            }
            InlinedStep::Loop {
                header,
                do_cond,
                body,
            } => {
                let body_stmts =
                    emit_inlined_steps(body, mws, head_aware, header_pool, inlined_on_error)?;
                if let Some(dc) = do_cond {
                    step_stmts.push(format!("do {{ {} }} while ({dc});", body_stmts.join(" ")));
                } else {
                    step_stmts.push(format!("{header} {{ {} }}", body_stmts.join(" ")));
                }
            }
            InlinedStep::Switch {
                discriminant,
                cases,
            } => {
                let mut case_strs = Vec::with_capacity(cases.len());
                for (test, scoped, body) in cases {
                    let lbl = match test {
                        Some(t) => format!("case {t}:"),
                        None => "default:".to_string(),
                    };
                    if body.is_empty() {
                        case_strs.push(lbl);
                    } else {
                        let body_stmts = emit_inlined_steps(
                            body,
                            mws,
                            head_aware,
                            header_pool,
                            inlined_on_error,
                        )?;
                        let joined = body_stmts.join(" ");
                        if *scoped {
                            case_strs.push(format!("{lbl} {{ {joined} }}"));
                        } else {
                            case_strs.push(format!("{lbl} {joined}"));
                        }
                    }
                }
                step_stmts.push(format!(
                    "switch ({discriminant}) {{ {} }}",
                    case_strs.join(" ")
                ));
            }
            InlinedStep::IfBranch {
                test,
                consequent,
                alternate,
            } => {
                let cons_stmts = emit_inlined_steps(
                    consequent,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                if let Some(alt) = alternate {
                    let alt_stmts =
                        emit_inlined_steps(alt, mws, head_aware, header_pool, inlined_on_error)?;
                    step_stmts.push(format!(
                        "if ({test}) {{ {} }} else {{ {} }}",
                        cons_stmts.join(" "),
                        alt_stmts.join(" ")
                    ));
                } else {
                    step_stmts.push(format!("if ({test}) {{ {} }}", cons_stmts.join(" ")));
                }
            }
            InlinedStep::TryBlock {
                try_body,
                catch,
                finally_body,
            } => {
                let try_stmts = emit_inlined_steps(
                    try_body,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                let mut code = format!("try {{ {} }}", try_stmts.join(" "));
                if let Some((cv, cb)) = catch {
                    let catch_stmts = emit_inlined_steps(
                        cb,
                        mws,
                        head_aware,
                        header_pool,
                        inlined_on_error,
                    )?;
                    if let Some(v) = cv {
                        code.push_str(&format!(" catch ({v}) {{ {} }}", catch_stmts.join(" ")));
                    } else {
                        code.push_str(&format!(" catch {{ {} }}", catch_stmts.join(" ")));
                    }
                }
                if let Some(fb) = finally_body {
                    let fin_stmts = emit_inlined_steps(
                        fb,
                        mws,
                        head_aware,
                        header_pool,
                        inlined_on_error,
                    )?;
                    code.push_str(&format!(" finally {{ {} }}", fin_stmts.join(" ")));
                }
                step_stmts.push(code);
            }
            InlinedStep::Block(body) => {
                let blk_stmts = emit_inlined_steps(
                    body,
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                step_stmts.push(format!("{{ {} }}", blk_stmts.join(" ")));
            }
            InlinedStep::Labeled { label, body } => {
                let lbl_stmts = emit_inlined_steps(
                    std::slice::from_ref(body.as_ref()),
                    mws,
                    head_aware,
                    header_pool,
                    inlined_on_error,
                )?;
                step_stmts.push(format!("{label}: {}", lbl_stmts.join(" ")));
            }
        }
    }
    Some(step_stmts)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_inlined_response_with_mws(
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
    let mut cond_timeouts: Vec<(usize, u64, String)> = Vec::new();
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
            if let Some(cond) = &to.skip_cond {
                cond_timeouts.push((mw_idx, to.duration_ms, cond.clone()));
            } else if min_timeout.is_none_or(|(_, cur)| to.duration_ms < cur) {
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
            if let Some(cond) = &cm.skip_cond {
                let target = if entered_async {
                    &mut async_guards
                } else {
                    &mut auth_guards
                };
                target.push(format!("const __pyris_cors_skip = (({cond}) === true);"));
            }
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
                if cm.skip_cond.is_some() {
                    target.push(format!(
                        "let __pyris_co = \"\"; if (!__pyris_cors_skip) {{ const __pyris_co_in = request.headers.get(\"origin\") || \"\"; __pyris_co = {eval}; }}"
                    ));
                } else {
                    target.push(format!(
                        "const __pyris_co_in = request.headers.get(\"origin\") || \"\"; const __pyris_co = {eval};"
                    ));
                }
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
                    if cm.skip_cond.is_some() {
                        target.push(format!("if (!__pyris_cors_skip) {ret}"));
                    } else {
                        target.push(ret);
                    }
                } else if cm.skip_cond.is_some() {
                    target.push(format!("if (method === \"OPTIONS\" && !__pyris_cors_skip) {ret}"));
                } else {
                    target.push(format!("if (method === \"OPTIONS\") {ret}"));
                }
            }
        }
        let has_custom_skip = mw.custom_steps_skip_cond.is_some();
        let (folded_setvars, alias_setvars) = if has_custom_skip {
            (
                vec![false; mw.custom_steps.len()],
                vec![false; mw.custom_steps.len()],
            )
        } else {
            compute_const_folded_setvars(&mw.custom_steps)
        };
        if has_custom_skip && mw.custom_steps_is_async {
            entered_async = true;
        }
        let mut custom_skip_stmts: Vec<String> = Vec::new();
        let mut custom_skip_decls: Vec<String> = Vec::new();
        let mut pending_inline_header: Option<(String, String)> = None;
        for (step_idx, step) in mw.custom_steps.iter().enumerate() {
            // Round 34: Per-step sync/async split — only enter async IIFE at the first
            // step requiring an async/try-catch boundary.
            if !has_custom_skip
                && mw.custom_steps_is_async
                && mw
                    .custom_steps_first_async_idx
                    .is_some_and(|first| step_idx >= first)
            {
                entered_async = true;
            }
            let target_guards = if has_custom_skip {
                &mut custom_skip_stmts
            } else if entered_async {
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
                CustomMwStep::DestructDecl {
                    is_const,
                    pattern_js,
                    expr,
                    idents,
                } => {
                    let pat_js = pattern_js.replace("__PYRIS_MW_", &mw_prefix);
                    let local_expr = expr.replace("__PYRIS_MW_", &mw_prefix);
                    let local_ids: Vec<String> = idents
                        .iter()
                        .map(|id| id.replace("__PYRIS_MW_", &mw_prefix))
                        .collect();
                    let used_in_post = !mw.custom_post_steps.is_empty()
                        && local_ids
                            .iter()
                            .any(|id| crate::jsx_aot::contains_ident(&post_expr_renamed, id));
                    if used_in_post && !local_ids.is_empty() {
                        hoisted_let_decls.push(format!("let {};", local_ids.join(", ")));
                        target_guards.push(format!("({pat_js} = {local_expr});"));
                    } else {
                        let kw = if *is_const { "const" } else { "let" };
                        target_guards.push(format!("{kw} {pat_js} = {local_expr};"));
                    }
                }
                CustomMwStep::Stmt(s) => {
                    let stmt_js = s.replace("__PYRIS_MW_", &mw_prefix);
                    if let Some(rest) = stmt_js.strip_prefix("let ") {
                        let local_id = rest
                            .split(|c: char| c == ' ' || c == '=' || c == ';')
                            .next()
                            .unwrap_or("");
                        let used_in_post = !local_id.is_empty()
                            && !mw.custom_post_steps.is_empty()
                            && crate::jsx_aot::contains_ident(&post_expr_renamed, local_id);
                        if used_in_post {
                            hoisted_let_decls.push(format!("let {local_id};"));
                            if let Some(eq_idx) = rest.find(" = ") {
                                let rhs = &rest[eq_idx + 3..];
                                target_guards.push(format!("{local_id} = {rhs}"));
                            }
                            continue;
                        }
                    }
                    target_guards.push(stmt_js);
                }
                CustomMwStep::SetVar { expr, .. } => {
                    if !folded_setvars[step_idx] && !alias_setvars[step_idx] {
                        let val_expr = expr.replace("__PYRIS_MW_", &mw_prefix);
                        if has_custom_skip {
                            if let Some((_, prev_expr)) = mw
                                .custom_steps_skip_inits
                                .iter()
                                .find(|(idx, _)| *idx == step_idx)
                            {
                                custom_skip_decls.push(format!(
                                    "let __pyris_var_{var_idx} = {prev_expr};"
                                ));
                            } else {
                                custom_skip_decls.push(format!("let __pyris_var_{var_idx};"));
                            }
                            target_guards.push(format!("__pyris_var_{var_idx} = {val_expr};"));
                        } else {
                            target_guards
                                .push(format!("const __pyris_var_{var_idx} = {val_expr};"));
                        }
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
                CustomMwStep::If { hoisted_vars, .. }
                | CustomMwStep::Try { hoisted_vars, .. }
                | CustomMwStep::Switch { hoisted_vars, .. }
                | CustomMwStep::Loop { hoisted_vars, .. } => {
                    for (_, var_name, prev_opt) in hoisted_vars {
                        let decl = match prev_opt {
                            Some(prev_expr) => format!("let {var_name} = {prev_expr};"),
                            None => format!("let {var_name};"),
                        };
                        if has_custom_skip {
                            custom_skip_decls.push(decl);
                        } else {
                            target_guards.push(decl);
                        }
                    }
                    var_idx += hoisted_vars.len();
                    let Some(ctrl_js) = emit_custom_control_step_js(
                        step,
                        hoisted_vars,
                        None,
                        &outer_refs,
                        header_pool,
                        &mw_prefix,
                        head_aware,
                    ) else {
                        return false;
                    };
                    target_guards.push(ctrl_js);
                }
            }
        }
        if let Some(skip_cond) = &mw.custom_steps_skip_cond {
            let target_guards = if entered_async {
                &mut async_guards
            } else {
                &mut auth_guards
            };
            target_guards.extend(custom_skip_decls);
            if !custom_skip_stmts.is_empty() {
                let skip_js = skip_cond.replace("__PYRIS_MW_", &mw_prefix);
                target_guards.push(format!(
                    "if (!(({skip_js}) === true)) {{ {} }}",
                    custom_skip_stmts.join(" ")
                ));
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
            if branches.iter().any(SomeBranch::has_async) {
                let jwt_var = format!("__pyris_sjwt_{mw_idx}_{si}");
                let has_jwt = branches.iter().any(SomeBranch::has_jwt);
                entered_async = true;
                async_guards.push(emit_some_guard_js_with_jwt(
                    branches,
                    &outer_refs,
                    header_pool,
                    uid,
                    has_jwt.then_some(jwt_var.as_str()),
                    &mw.some_guard_vars,
                    true,
                ));
            } else {
                let dst = if entered_async {
                    &mut async_guards
                } else {
                    &mut auth_guards
                };
                dst.push(emit_some_guard_js_with_jwt(
                    branches,
                    &outer_refs,
                    header_pool,
                    uid,
                    None,
                    &mw.some_guard_vars,
                    true,
                ));
            }
        }
        let target_guards = if entered_async {
            &mut async_guards
        } else {
            &mut auth_guards
        };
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
                .map(|bl| (bl.max_size, emit_plain_text_status_hdr(413, &outer_refs, header_pool)))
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
            if !super::zod_validator::emit_zod_validator_guard(
                zv,
                mw_idx,
                mws,
                params,
                head_aware,
                header_pool,
                &mut async_guards,
            ) {
                return false;
            }
        }
        if let Some(dh) = &mw.define_handler_form2 {
            if !dh.inputs.is_empty() {
                entered_async = true;
            }
            let target_guards = if entered_async {
                &mut async_guards
            } else {
                &mut auth_guards
            };
            if !super::define_handler::emit_define_handler_form2_guard(
                dh,
                mw_idx,
                mws,
                params,
                head_aware,
                header_pool,
                target_guards,
            ) {
                return false;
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
                    CustomMwStep::DestructDecl {
                        is_const,
                        pattern_js,
                        expr,
                        ..
                    } => {
                        let kw = if *is_const { "const" } else { "let" };
                        let pat_js = pattern_js.replace("__PYRIS_MW_", &hv_prefix);
                        let local_expr = expr.replace("__PYRIS_MW_", &hv_prefix);
                        inner_stmts.push(format!("{kw} {pat_js} = {local_expr};"));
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
                    CustomMwStep::SetVar { .. }
                    | CustomMwStep::If { .. }
                    | CustomMwStep::Try { .. }
                    | CustomMwStep::Switch { .. }
                    | CustomMwStep::Loop { .. } => return false,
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

    let Some(step_stmts) = emit_inlined_steps(
        &inlined.steps,
        mws,
        head_aware,
        header_pool,
        inlined_on_error,
    ) else {
        return false;
    };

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
        && !steps_any_response(&inlined.steps, &|r| (200..=299).contains(&r.status))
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
            && et.skip_cond.is_none()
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

    let any_custom_post_set_res = mws
        .iter()
        .any(|m| custom_post_uses_set_res(&m.custom_post_steps));
    let eff_head_aware =
        if etag_info.is_some() || compress_info.is_some() || any_custom_post_set_res {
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
            Timeout(u64, String, Option<String>),
            Timing(String),
            Logger(String, bool),
            Etag(&'static str, String, Option<String>),
            Compress(String, u64, Option<String>),
            Cache(&'static str, String, Option<String>),
            PrettyJson(u64, String, bool, Option<String>),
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
            let ret_cpr = if any_custom_post_set_res {
                "return __cpr || new Response(null);"
            } else {
                "return __cpr;"
            };
            let guarded_body = if needs_pn {
                format!("if (!__pyris_pn{cp_mw_idx}) return __cpr; {body_js} {ret_cpr}")
            } else {
                format!("{body_js} {ret_cpr}")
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
            let hdr_504 = emit_plain_text_status_hdr(504, &outer_refs, header_pool);
            wraps.push((to_idx, AsyncWrap::Timeout(to_ms, hdr_504, None)));
        }
        for (to_idx, to_ms, skip_cond) in cond_timeouts {
            let outer_refs: Vec<&StaticHeaderMw> = mws[..to_idx].iter().collect();
            let hdr_504 = emit_plain_text_status_hdr(504, &outer_refs, header_pool);
            wraps.push((to_idx, AsyncWrap::Timeout(to_ms, hdr_504, Some(skip_cond))));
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
            let (pre_stmt, lf_ref, has_skip) = emit_logger_pre_stmt(lg);
            pre_stmts.push((lg_idx, pre_stmt));
            wraps.push((lg_idx, AsyncWrap::Logger(lf_ref, has_skip)));
        }
        if let (Some((et_idx, _, et)), Some((weak_s, ret_s))) = (etag_info, etag_call_args) {
            wraps.push((et_idx, AsyncWrap::Etag(weak_s, ret_s, et.skip_cond.clone())));
        }
        if let (Some((cp_idx, _, cp)), Some((enc_s, thr))) = (compress_info, compress_call_args) {
            wraps.push((cp_idx, AsyncWrap::Compress(enc_s, thr, cp.skip_cond.clone())));
        }
        if let Some((ca_idx, _, ca)) = cache_info {
            let (fn_name, ca_args) = format_cache_call_args(ca);
            wraps.push((ca_idx, AsyncWrap::Cache(fn_name, ca_args, ca.skip_cond.clone())));
        }
        if let Some((pj_idx, _, pj)) = pretty_json_info {
            wraps.push((
                pj_idx,
                AsyncWrap::PrettyJson(pj.space, pj.query.clone(), pj.force, pj.skip_cond.clone()),
            ));
        }
        pre_stmts.sort_by_key(|(idx, _)| *idx);
        wraps.sort_by(|(a, _), (b, _)| b.cmp(a));
        for (_, w) in wraps {
            match w {
                AsyncWrap::Timeout(ms, hdr_504, skip_cond) => {
                    if let Some(cond) = skip_cond {
                        promise_expr = format!(
                            "(({cond}) === true ? {promise_expr} : __pyris_timeout({promise_expr}, {ms}, {hdr_504}))"
                        );
                    } else {
                        promise_expr = format!("__pyris_timeout({promise_expr}, {ms}, {hdr_504})");
                    }
                }
                AsyncWrap::Timing(finish) => {
                    promise_expr = format!("{promise_expr}.then((__tr) => {finish})");
                }
                AsyncWrap::Logger(lf_ref, has_skip) => {
                    if has_skip {
                        promise_expr = format!(
                            "{promise_expr}.then((__lr) => (__lskip || __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env), __lr))"
                        );
                    } else {
                        promise_expr = format!(
                            "{promise_expr}.then((__lr) => (__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env), __lr))"
                        );
                    }
                }
                AsyncWrap::Etag(weak_s, ret_s, skip_cond) => {
                    if let Some(cond) = skip_cond {
                        promise_expr = format!(
                            "{promise_expr}.then((__er) => (({cond}) === true ? __er : __pyris_etag(__er, request, {weak_s}, {ret_s})))"
                        );
                    } else {
                        promise_expr = format!(
                            "{promise_expr}.then((__er) => __pyris_etag(__er, request, {weak_s}, {ret_s}))"
                        );
                    }
                }
                AsyncWrap::Compress(enc_s, thr, skip_cond) => {
                    if let Some(cond) = skip_cond {
                        promise_expr = format!(
                            "{promise_expr}.then((__cr) => (({cond}) === true ? __cr : __pyris_compress(__cr, request, {enc_s}, {thr})))"
                        );
                    } else {
                        promise_expr = format!(
                            "{promise_expr}.then((__cr) => __pyris_compress(__cr, request, {enc_s}, {thr}))"
                        );
                    }
                }
                AsyncWrap::Cache(fn_name, ca_args, skip_cond) => {
                    if let Some(cond) = skip_cond {
                        promise_expr = format!(
                            "(({cond}) === true ? {promise_expr} : {fn_name}(request, executionCtx, {ca_args}, () => {promise_expr}))"
                        );
                    } else {
                        promise_expr = format!(
                            "{fn_name}(request, executionCtx, {ca_args}, () => {promise_expr})"
                        );
                    }
                }
                AsyncWrap::PrettyJson(space, query, force, skip_cond) => {
                    let inner_pj = if force {
                        format!("__pyris_pretty_json(__pr, {space})")
                    } else {
                        format!(
                            "(__queryStart > 0 && __pyris_query(__url, __queryStart, {query:?}) !== undefined ? __pyris_pretty_json(__pr, {space}) : __pr)"
                        )
                    };
                    if let Some(cond) = skip_cond {
                        promise_expr = format!(
                            "{promise_expr}.then((__pr) => (({cond}) === true ? __pr : {inner_pj}))"
                        );
                    } else {
                        promise_expr = format!("{promise_expr}.then((__pr) => {inner_pj})");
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
        if head_aware && any_custom_post_set_res {
            promise_expr =
                format!("{promise_expr}.then((__r) => (__isHead && __r ? new Response(null, __r) : __r))");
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
        let has_early_ret = !post_guards.is_empty() || steps_have_early_return(&inlined.steps);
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
        if any_custom_post_set_res {
            if head_aware {
                parts.push(
                    "return __cpr ? (__isHead ? new Response(null, __cpr) : __cpr) : new Response(null);"
                        .to_string(),
                );
            } else {
                parts.push("return __cpr || new Response(null);".to_string());
            }
        } else {
            parts.push("return __cpr;".to_string());
        }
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
        if let Some(cond) = &ca.skip_cond {
            parts.push(format!(
                "return ({cond}) === true ? ({next_fn})() : {fn_name}(request, executionCtx, {ca_args}, {next_fn});"
            ));
        } else {
            parts.push(format!(
                "return {fn_name}(request, executionCtx, {ca_args}, {next_fn});"
            ));
        }
        if parts.len() == 1 {
            out.push_str(&format!("{indent}{}\n", parts[0]));
        } else {
            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
        }
    } else if let (Some((_, cp_split, cp)), Some((enc_s, thr))) =
        (compress_info, compress_call_args)
    {
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(cp_split);
        let has_early_ret = !post_guards.is_empty()
            || steps_have_early_return(&inlined.steps);
        let mut parts = pre_guards;
        let wrap_cp = |expr: String| -> String {
            if let Some(cond) = &cp.skip_cond {
                format!(
                    "const __cr = {expr}; return ({cond}) === true ? __cr : __pyris_compress(__cr, request, {enc_s}, {thr});"
                )
            } else {
                format!("return __pyris_compress({expr}, request, {enc_s}, {thr});")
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
                parts.push(wrap_cp(expr.to_string()));
            } else {
                parts.push(wrap_cp(format!("(() => {{ {ret_stmt} }})()")));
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
            parts.push(wrap_cp(format!("(() => {{ {} }})()", inner.join(" "))));
        }
        if parts.len() == 1 && cp.skip_cond.is_none() {
            out.push_str(&format!("{indent}{}\n", parts[0]));
        } else {
            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
        }
    } else if let Some((_, pj_split, pj)) = pretty_json_info {
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(pj_split);
        let has_early_ret = !post_guards.is_empty()
            || steps_have_early_return(&inlined.steps);
        let mut parts = pre_guards;
        let space = pj.space;
        let query = &pj.query;
        let force = pj.force;
        let wrap_res = |expr: String| -> String {
            if let Some(cond) = &pj.skip_cond {
                if force {
                    format!(
                        "const __pr = {expr}; return ({cond}) === true ? __pr : __pyris_pretty_json(__pr, {space});"
                    )
                } else {
                    format!(
                        "const __pr = {expr}; return ({cond}) === true ? __pr : ((__queryStart > 0 && __pyris_query(__url, __queryStart, {query:?}) !== undefined) ? __pyris_pretty_json(__pr, {space}) : __pr);"
                    )
                }
            } else if force {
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
    } else if let (Some((_, et_split, et)), Some((weak_s, ret_s))) = (etag_info, etag_call_args) {
        let mut pre_guards = auth_guards;
        let post_guards = pre_guards.split_off(et_split);
        let has_early_ret = !post_guards.is_empty()
            || steps_have_early_return(&inlined.steps);
        let mut parts = pre_guards;
        let wrap_et = |expr: String| -> String {
            if let Some(cond) = &et.skip_cond {
                format!(
                    "const __er = {expr}; return ({cond}) === true ? __er : __pyris_etag(__er, request, {weak_s}, {ret_s});"
                )
            } else {
                format!("return __pyris_etag({expr}, request, {weak_s}, {ret_s});")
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
                parts.push(wrap_et(expr.to_string()));
            } else {
                parts.push(wrap_et(format!("(() => {{ {ret_stmt} }})()")));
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
            parts.push(wrap_et(format!("(() => {{ {} }})()", inner.join(" "))));
        }
        if parts.len() == 1 && et.skip_cond.is_none() {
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
        let mut lf_ref_opt: Option<(String, bool)> = None;
        if let Some((lg_idx, _, lg)) = logger_info {
            let (pre_stmt, lf_ref, has_skip) = emit_logger_pre_stmt(lg);
            pre_stmts.push((lg_idx, pre_stmt));
            lf_ref_opt = Some((lf_ref, has_skip));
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
            || steps_have_early_return(&inlined.steps);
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
            (Some(finish), Some((lf_ref, has_skip))) => {
                parts.push(format!("const __lr = {finish};"));
                if has_skip {
                    parts.push(format!(
                        "if (!__lskip) __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);"
                    ));
                } else {
                    parts.push(format!(
                        "__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);"
                    ));
                }
                parts.push("return __lr;".to_string());
            }
            (Some(finish), None) => {
                parts.push(format!("return {finish};"));
            }
            (None, Some((lf_ref, has_skip))) => {
                if has_skip {
                    parts.push(format!(
                        "if (!__lskip) __pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);"
                    ));
                } else {
                    parts.push(format!(
                        "__pyris_log_end({lf_ref}, method, __lp, __lr.status, __lt, env);"
                    ));
                }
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

fn custom_post_uses_set_res(steps: &[CustomPostStep]) -> bool {
    steps.iter().any(|step| match step {
        CustomPostStep::Stmt(s) => s.contains("__pyris_set_res("),
        CustomPostStep::If {
            then_steps,
            else_steps,
            ..
        } => custom_post_uses_set_res(then_steps) || custom_post_uses_set_res(else_steps),
        CustomPostStep::Try {
            try_steps,
            catch_clause,
            finally_steps,
        } => {
            custom_post_uses_set_res(try_steps)
                || catch_clause
                    .as_ref()
                    .is_some_and(|(_, cs)| custom_post_uses_set_res(cs))
                || custom_post_uses_set_res(finally_steps)
        }
        CustomPostStep::Switch { cases, .. } => cases
            .iter()
            .any(|(_, cs, _)| custom_post_uses_set_res(cs)),
        CustomPostStep::Loop { body_steps, .. } => custom_post_uses_set_res(body_steps),
        CustomPostStep::LocalConst { .. } | CustomPostStep::SetHeader { .. } => false,
    })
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
            CustomPostStep::Try {
                try_steps,
                catch_clause,
                finally_steps,
            } => {
                let tb = emit_custom_post_steps_js(try_steps, mw_prefix, res_var);
                if try_steps.is_empty() && catch_clause.is_none() {
                    let fb = emit_custom_post_steps_js(finally_steps, mw_prefix, res_var);
                    if !fb.is_empty() {
                        parts.push(fb);
                    }
                } else if catch_clause.is_none() && finally_steps.is_empty() {
                    if !tb.is_empty() {
                        parts.push(tb);
                    }
                } else {
                    let mut s = format!("try {{ {tb} }}");
                    if let Some((param, csteps)) = catch_clause {
                        let cb = emit_custom_post_steps_js(csteps, mw_prefix, res_var);
                        if let Some(p) = param {
                            let pid = p.replace("__PYRIS_MW_", mw_prefix);
                            s.push_str(&format!(" catch ({pid}) {{ {cb} }}"));
                        } else {
                            s.push_str(&format!(" catch {{ {cb} }}"));
                        }
                    }
                    if !finally_steps.is_empty() {
                        let fb = emit_custom_post_steps_js(finally_steps, mw_prefix, res_var);
                        s.push_str(&format!(" finally {{ {fb} }}"));
                    }
                    parts.push(s);
                }
            }
            CustomPostStep::Switch {
                discriminant,
                cases,
            } => {
                let disc = discriminant
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let mut case_parts = Vec::with_capacity(cases.len());
                for (test_opt, csteps, ends_with_break) in cases {
                    let lbl = match test_opt {
                        Some(t) => {
                            let tj = t
                                .replace("__PYRIS_MW_", mw_prefix)
                                .replace("__PYRIS_POST_RES__", res_var);
                            format!("case {tj}:")
                        }
                        None => "default:".to_string(),
                    };
                    let body = emit_custom_post_steps_js(csteps, mw_prefix, res_var);
                    let mut arm = lbl;
                    if !body.is_empty() {
                        arm.push(' ');
                        arm.push_str(&body);
                    }
                    if *ends_with_break {
                        arm.push_str(" break;");
                    }
                    case_parts.push(arm);
                }
                parts.push(format!("switch ({disc}) {{ {} }}", case_parts.join(" ")));
            }
            CustomPostStep::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
            } => {
                let hdr = header_prefix
                    .replace("__PYRIS_MW_", mw_prefix)
                    .replace("__PYRIS_POST_RES__", res_var);
                let body = emit_custom_post_steps_js(body_steps, mw_prefix, res_var);
                if footer_suffix.is_empty() {
                    parts.push(format!("{hdr} {{ {body} }}"));
                } else {
                    let ftr = footer_suffix
                        .replace("__PYRIS_MW_", mw_prefix)
                        .replace("__PYRIS_POST_RES__", res_var);
                    parts.push(format!("{hdr} {{ {body} }} {ftr}"));
                }
            }
        }
    }
    parts.join(" ")
}

