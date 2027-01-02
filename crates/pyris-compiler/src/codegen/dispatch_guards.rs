//! Guard and middleware pre-check codegen helpers extracted from `dispatch.rs`.

use std::collections::BTreeMap;

use super::FusedHeaderPool;
use super::dispatch::append_vary_header;
use super::dispatch_cors::emit_conditional_cors_headers_js;
use super::dispatch_return::emit_custom_guard_return;
use super::inliner::{InlineKind, InlineResponse};
use super::middleware_fusion::{
    BodyLimitGuard, CorsOrigin, CsrfGuard, CustomMwStep, Ip4Rule, IpRestrictionGuard,
    JwtAuthGuard, JwtAuthKind, MethodOverrideMode, MethodOverrideMw, MountMw, RequestIdMw,
    SomeBranch, StaticHeaderMw, TrailingSlashKind, TrailingSlashMw,
};

pub(super) fn emit_mw_on_error_return(
    oe: &super::middleware_fusion::BodyLimitOnError,
    outer_refs: &[&StaticHeaderMw],
    throw_outer_refs: &[&StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
) -> Option<String> {
    let mws = if oe.is_throw {
        throw_outer_refs
    } else {
        outer_refs
    };
    let ret_stmt =
        emit_custom_guard_return(&oe.res, oe.is_throw, mws, "", head_aware, header_pool)?;
    if oe.res.preamble.is_empty() {
        Some(ret_stmt)
    } else {
        Some(format!("{{ {} {ret_stmt} }}", oe.res.preamble.join(" ")))
    }
}

pub(super) fn emit_body_limit_error_return(
    bl: &BodyLimitGuard,
    outer_refs: &[&StaticHeaderMw],
    throw_outer_refs: &[&StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
) -> Option<String> {
    if let Some(oe) = &bl.on_error {
        emit_mw_on_error_return(oe, outer_refs, throw_outer_refs, head_aware, header_pool)
    } else {
        Some(emit_official_guard_return(
            413,
            "Payload Too Large",
            false,
            Vec::new(),
            throw_outer_refs,
            header_pool,
        ))
    }
}

pub(super) fn emit_request_id_stmt(rid: &RequestIdMw) -> String {
    let gen_expr = rid
        .generator_cb
        .as_ref()
        .map(|cb| cb.expr_js.as_str())
        .unwrap_or("crypto.randomUUID()");
    if let Some(cond) = &rid.skip_cond {
        let body = if let Some(hname) = &rid.header_name {
            let hname_lower = hname.to_ascii_lowercase();
            let limit = rid.limit_length;
            format!(
                "__pyris_req_id_opt = request.headers.get({hname_lower:?}); if (!__pyris_req_id_opt || __pyris_req_id_opt.length > {limit} || __REQ_ID_RE.test(__pyris_req_id_opt)) __pyris_req_id_opt = {gen_expr};"
            )
        } else {
            format!("__pyris_req_id_opt = {gen_expr};")
        };
        return format!("let __pyris_req_id_opt; if (!(({cond}) === true)) {{ {body} }}");
    }
    if let Some(hname) = &rid.header_name {
        let hname_lower = hname.to_ascii_lowercase();
        let limit = rid.limit_length;
        format!(
            "let __pyris_req_id = request.headers.get({hname_lower:?}); if (!__pyris_req_id || __pyris_req_id.length > {limit} || __REQ_ID_RE.test(__pyris_req_id)) __pyris_req_id = {gen_expr};"
        )
    } else {
        format!("const __pyris_req_id = {gen_expr};")
    }
}

pub(super) fn emit_trailing_slash_guard_js(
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
    let skip_cond_prefix = match &ts.skip_cond {
        Some(cond) => format!("!(({cond}) === true) && "),
        None => String::new(),
    };
    let skip_fn_suffix = match &ts.skip_fn_expr {
        Some(expr) => format!(" && !({expr})?.(pathname)"),
        None => String::new(),
    };
    h.remove("location");
    if h.is_empty() {
        format!(
            "if ({skip_cond_prefix}{method_cond}{path_cond}{skip_fn_suffix}) return new Response(null, {{ status: 301, headers: {{ location: {loc_expr} }} }});"
        )
    } else {
        let mut pairs = Vec::with_capacity(h.len() + 1);
        for (k, v) in &h {
            pairs.push(format!("{k:?}: {v:?}"));
        }
        pairs.push(format!("location: {loc_expr}"));
        format!(
            "if ({skip_cond_prefix}{method_cond}{path_cond}{skip_fn_suffix}) return new Response(null, {{ status: 301, headers: {{ {} }} }});",
            pairs.join(", ")
        )
    }
}

pub(super) fn emit_plain_text_status_hdr(
    status: u16,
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
        if let Some(cm) = &outer.cors {
            if cm.skip_cond.is_none() && !cm.omit_vary && !matches!(cm.origin, CorsOrigin::Any) {
                append_vary_header(&mut h, "Origin");
            }
        }
        for (k, v) in &outer.post {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &outer.post_delete {
            h.remove(&k.to_ascii_lowercase());
        }
    }
    header_pool.intern(status, h)
}

/// Clones `outer_mws` for an official guard that throws `HTTPException`, marking `cors.omit_vary`
/// on any outer `cors()` that belongs to the same `hono/combine` `every(...)` group (because
/// `every()` runs `compose()` without `onError`, so an inner throw aborts `cors()` before its
/// post-`next()` `Vary: Origin` append while keeping pre-`next()` `Access-Control-Allow-Origin`).
pub(super) fn guard_outer_mws_for_throw(
    outer_mws: &[&StaticHeaderMw],
    cur_group: Option<&str>,
) -> Vec<StaticHeaderMw> {
    outer_mws
        .iter()
        .map(|outer| {
            let mut cloned = (*outer).clone();
            if cur_group.is_some() && cloned.combine_group.as_deref() == cur_group {
                if let Some(cm) = cloned.cors.as_mut() {
                    cm.omit_vary = true;
                }
            }
            cloned
        })
        .collect()
}

/// Emits the short-circuit `return ...` statement for an official Hono guard (`bearerAuth`,
/// `basicAuth`, `bodyLimit`, `csrf`, `ipRestriction`, `some(...)`), preserving all outer
/// middleware headers (`pre`, `pre_dyn`, `post`, `post_delete`, `cors`, and `requestId`).
pub(super) fn emit_official_guard_return(
    status: u16,
    body_text: &str,
    is_text: bool,
    extra_headers: Vec<(String, String)>,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> String {
    let guard_res = InlineResponse {
        kind: if is_text {
            InlineKind::Text
        } else {
            InlineKind::Body
        },
        body_expr: format!("{body_text:?}"),
        status,
        status_expr: None,
        extra_headers: extra_headers.clone(),
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: false,
        is_async: false,
    };
    if let Some(stmt) =
        emit_custom_guard_return(&guard_res, !is_text, outer_mws, "", false, header_pool)
    {
        return stmt;
    }
    let mut h = BTreeMap::new();
    for outer in outer_mws {
        for (k, v) in &outer.pre {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    if is_text {
        h.entry("content-type".to_string())
            .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
    }
    for (k, v) in extra_headers {
        h.insert(k.to_ascii_lowercase(), v);
    }
    for outer in outer_mws.iter().rev() {
        for (k, v) in &outer.post {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &outer.post_delete {
            h.remove(&k.to_ascii_lowercase());
        }
    }
    let hdr = header_pool.intern(status, h);
    format!("return new Response({body_text:?}, {hdr});")
}

fn jwt_verify_opts_expr(jg: &JwtAuthGuard) -> String {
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
    if opt_fields.is_empty() {
        "null".to_string()
    } else {
        format!("{{ {} }}", opt_fields.join(", "))
    }
}

fn jwt_verify_call_expr(jg: &JwtAuthGuard, tok_var: &str, opts_expr: &str) -> String {
    match &jg.kind {
        JwtAuthKind::Hmac { secret, alg } => {
            format!("await __pyris_jwt_verify({tok_var}, {secret:?}, {alg:?}, {opts_expr})")
        }
        JwtAuthKind::Jwk {
            keys_expr,
            keys_cb,
            jwks_uri,
            jwks_uri_cb,
            algs,
            ..
        } => {
            let algs_s = format!(
                "[{}]",
                algs.iter()
                    .map(|a| format!("{a:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if keys_cb.is_none() && jwks_uri_cb.is_none() {
                let keys_s = keys_expr.as_deref().unwrap_or("null");
                let uri_s = match jwks_uri {
                    Some(u) => format!("{u:?}"),
                    None => "null".to_string(),
                };
                format!("await __pyris_jwk_verify({tok_var}, {keys_s}, {uri_s}, {algs_s}, {opts_expr})")
            } else {
                let keys_s = if let Some(cb) = keys_cb {
                    cb.expr_js.clone()
                } else {
                    keys_expr.as_deref().unwrap_or("null").to_string()
                };
                let uri_s = if let Some(cb) = jwks_uri_cb {
                    cb.expr_js.clone()
                } else {
                    match jwks_uri {
                        Some(u) => format!("{u:?}"),
                        None => "null".to_string(),
                    }
                };
                format!(
                    "await (async () => {{ try {{ const __jk = {keys_s}; const __ju = {uri_s}; return await __pyris_jwk_verify({tok_var}, __jk, __ju, {algs_s}, {opts_expr}); }} catch (__je) {{ if (__je instanceof Error && __je.constructor === Error) throw __je; return null; }} }})()"
                )
            }
        }
    }
}

/// Returns `(sync_extract_and_401_js, async_verify_and_401_js)` for a `JwtAuthGuard`.
pub(super) fn emit_jwt_guard_parts(
    jg: &JwtAuthGuard,
    suffix: &str,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> (String, String) {
    let mut h = BTreeMap::new();
    let mut dyn_hdr_stmts: Vec<String> = Vec::new();
    for outer in outer_mws {
        for (k, v) in &outer.pre {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
        for (k, v, append) in &outer.pre_dyn {
            if !v.contains("__PYRIS_MW_") {
                let kl = k.to_ascii_lowercase();
                if *append || kl == "set-cookie" {
                    dyn_hdr_stmts.push(format!("__r.headers.append({kl:?}, {v});"));
                } else {
                    dyn_hdr_stmts.push(format!("__r.headers.set({kl:?}, {v});"));
                }
            }
        }
    }
    for outer in outer_mws.iter().rev() {
        if let Some(cm) = &outer.cors {
            if cm.skip_cond.is_some() {
                dyn_hdr_stmts.push(emit_conditional_cors_headers_js(
                    cm,
                    "__r.headers",
                    "__pyris_cors_skip",
                ));
            } else {
                if cm.credentials {
                    h.insert("access-control-allow-credentials".to_string(), "true".to_string());
                }
                if let Some(exp) = &cm.expose_headers {
                    if !exp.is_empty() {
                        h.insert("access-control-expose-headers".to_string(), exp.clone());
                    }
                }
                match &cm.origin {
                    CorsOrigin::Any => {
                        h.insert("access-control-allow-origin".to_string(), "*".to_string());
                    }
                    CorsOrigin::Single(s) => {
                        if !cm.omit_vary {
                            append_vary_header(&mut h, "Origin");
                        }
                        if !s.is_empty() {
                            h.insert("access-control-allow-origin".to_string(), s.clone());
                        }
                    }
                    CorsOrigin::List(list) => {
                        if !cm.omit_vary {
                            append_vary_header(&mut h, "Origin");
                        }
                        let cond = list
                            .iter()
                            .map(|o| format!("__co === {o:?}"))
                            .collect::<Vec<_>>()
                            .join(" || ");
                        dyn_hdr_stmts.push(format!(
                            "const __co = request.headers.get(\"origin\"); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co);"
                        ));
                    }
                    CorsOrigin::Dynamic { .. } => {
                        if !cm.omit_vary {
                            append_vary_header(&mut h, "Origin");
                        }
                        dyn_hdr_stmts.push(
                            "if (__pyris_co) __r.headers.set(\"access-control-allow-origin\", __pyris_co);"
                                .to_string(),
                        );
                    }
                }
            }
        }
        if let Some(rid) = outer.request_ids.last() {
            if let Some(hname) = &rid.header_name {
                let hname_lower = hname.to_ascii_lowercase();
                if rid.skip_cond.is_some() {
                    dyn_hdr_stmts.push(format!(
                        "if (__pyris_req_id_opt !== undefined) __r.headers.set({hname_lower:?}, __pyris_req_id_opt);"
                    ));
                } else {
                    dyn_hdr_stmts.push(format!(
                        "__r.headers.set({hname_lower:?}, __pyris_req_id);"
                    ));
                }
            }
        }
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
    let mk_401_ret = |err: &str, desc: &str| -> String {
        if dyn_hdr_stmts.is_empty() {
            format!("return __pyris_jwt_401(request, {realm_expr}, {err:?}, {desc:?}, {base_hdr});")
        } else {
            format!(
                "{{ const __r = __pyris_jwt_401(request, {realm_expr}, {err:?}, {desc:?}, {base_hdr}); {} return __r; }}",
                dyn_hdr_stmts.join(" ")
            )
        }
    };
    let opts_expr = jwt_verify_opts_expr(jg);
    let hdr_name = &jg.header_name;
    let cookie_else = match &jg.cookie {
        Some(ck) => format!(" else {{ __jt{suffix} = __pyris_get_cookie(request, {ck:?}); }}"),
        None => String::new(),
    };
    let allow_anon = matches!(jg.kind, JwtAuthKind::Jwk { allow_anon: true, .. });
    let missing_guard = if allow_anon {
        String::new()
    } else {
        let ret = mk_401_ret("invalid_request", "no authorization included in request");
        format!(" if (!__jt{suffix}) {ret}")
    };
    let bad_struct_ret = mk_401_ret("invalid_request", "invalid credentials structure");
    let sync_js = format!(
        "const __jc{suffix} = request.headers.get({hdr_name:?}); let __jt{suffix}; if (__jc{suffix}) {{ const __jp{suffix} = __jc{suffix}.split(/\\s+/); if (__jp{suffix}.length !== 2 || __jp{suffix}[0].toLowerCase() !== \"bearer\") {bad_struct_ret} __jt{suffix} = __jp{suffix}[1]; }}{cookie_else}{missing_guard}"
    );
    let verify_call = jwt_verify_call_expr(jg, &format!("__jt{suffix}"), &opts_expr);
    let verify_fail_ret = mk_401_ret("invalid_token", "token verification failure");
    let async_js = if allow_anon {
        format!(
            "let __pyris_jwt_{suffix}; if (__jt{suffix}) {{ __pyris_jwt_{suffix} = {verify_call}; if (!__pyris_jwt_{suffix}) {verify_fail_ret} }}"
        )
    } else {
        format!(
            "const __pyris_jwt_{suffix} = {verify_call}; if (!__pyris_jwt_{suffix}) {verify_fail_ret}"
        )
    };
    (sync_js, async_js)
}

pub(super) fn mount_strip_len(mw_path: &str) -> usize {
    mw_path.trim_end_matches('*').trim_end_matches('/').len()
}

pub(super) fn emit_mount_guard_js(mt: &MountMw, strip_len: usize, uid: &str) -> String {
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

fn build_ip_blocked_stmt(
    ir: &IpRestrictionGuard,
    raw_var: &str,
    addr_var: &str,
    remote_var: &str,
    outer_refs: &[&StaticHeaderMw],
    throw_outer_refs: &[&StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
) -> Option<String> {
    let oe = ir.on_error.as_ref()?;
    let raw_custom =
        emit_mw_on_error_return(oe, outer_refs, throw_outer_refs, head_aware, header_pool)?;
    let custom_stmt = raw_custom.replace("__PYRIS_IP_REMOTE__", remote_var);
    if custom_stmt.contains(remote_var) {
        Some(format!(
            "{{ const {remote_var} = {{ addr: {addr_var}, type: (typeof {raw_var} !== \"string\" && {raw_var}?.remote?.addressType) || ({addr_var}.indexOf(\":\") !== -1 ? \"IPv6\" : \"IPv4\") }}; {custom_stmt} }}"
        ))
    } else {
        Some(custom_stmt)
    }
}

pub(super) fn emit_ip_restriction_guard_js(
    ir: &IpRestrictionGuard,
    outer_refs: &[&StaticHeaderMw],
    throw_outer_refs: &[&StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    uid: usize,
) -> Option<String> {
    let ret_403 = emit_official_guard_return(
        403,
        "Forbidden",
        true,
        Vec::new(),
        throw_outer_refs,
        header_pool,
    );
    let raw_var = format!("__pyris_ipr_{uid}");
    let ip4_var = format!("__pyris_ip4_{uid}");
    let (mut parts, blocked_stmt) = if ir.on_error.is_some() {
        let addr_var = format!("__pyris_ipa_{uid}");
        let remote_var = format!("__pyris_iprem_{uid}");
        let blocked = build_ip_blocked_stmt(
            ir,
            &raw_var,
            &addr_var,
            &remote_var,
            outer_refs,
            throw_outer_refs,
            head_aware,
            header_pool,
        )?;
        (
            vec![
                format!("const {raw_var} = {};", ir.get_ip_expr),
                format!(
                    "const {addr_var} = typeof {raw_var} === \"string\" ? {raw_var} : {raw_var}?.remote?.address;"
                ),
                format!("const {ip4_var} = __pyris_ip4({addr_var});"),
                format!("if ({ip4_var} === -1) {ret_403}"),
            ],
            blocked,
        )
    } else {
        (
            vec![
                format!("const {raw_var} = {};", ir.get_ip_expr),
                format!(
                    "const {ip4_var} = __pyris_ip4(typeof {raw_var} === \"string\" ? {raw_var} : {raw_var}?.remote?.address);"
                ),
                format!("if ({ip4_var} === -1) {ret_403}"),
            ],
            ret_403,
        )
    };
    if !ir.deny_rules.is_empty() {
        if ir.deny_rules.iter().any(|r| matches!(r, Ip4Rule::Wildcard)) {
            parts.push(blocked_stmt);
            return Some(parts.join(" "));
        }
        let cond = format_ip4_rule_list(&ir.deny_rules, &ip4_var);
        parts.push(format!("if ({ip4_var} >= 0 && ({cond})) {blocked_stmt}"));
    }
    if ir.has_allow_list && !ir.allow_rules.iter().any(|r| matches!(r, Ip4Rule::Wildcard)) {
        let cond = format_ip4_rule_list(&ir.allow_rules, &ip4_var);
        parts.push(format!("if ({ip4_var} < 0 || !({cond})) {blocked_stmt}"));
    }
    Some(parts.join(" "))
}

/// Shared emitter for structured pre-`next()` control-flow steps (`CustomMwStep::If` and
/// `CustomMwStep::Try`) across route handlers, 404 guards, and `some()` branches.
pub(super) fn emit_custom_control_step_js(
    step: &CustomMwStep,
    active_vars: &[(String, String, Option<String>)],
    fail_break_lbl: Option<&str>,
    outer_refs: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
    mw_prefix: &str,
    head_aware: bool,
) -> Option<String> {
    fn emit_branch(
        steps: &[CustomMwStep],
        active_vars: &[(String, String, Option<String>)],
        fail_break_lbl: Option<&str>,
        outer_refs: &[&StaticHeaderMw],
        header_pool: &mut FusedHeaderPool,
        mw_prefix: &str,
        head_aware: bool,
    ) -> Option<String> {
        let mut parts = Vec::with_capacity(steps.len());
        for step in steps {
            match step {
                CustomMwStep::LocalConst { ident, expr } => {
                    let name = ident.replace("__PYRIS_MW_", mw_prefix);
                    let val = expr.replace("__PYRIS_MW_", mw_prefix);
                    parts.push(format!("const {name} = {val};"));
                }
                CustomMwStep::DestructDecl {
                    is_const,
                    pattern_js,
                    expr,
                    ..
                } => {
                    let kw = if *is_const { "const" } else { "let" };
                    let pat = pattern_js.replace("__PYRIS_MW_", mw_prefix);
                    let val = expr.replace("__PYRIS_MW_", mw_prefix);
                    parts.push(format!("{kw} {pat} = {val};"));
                }
                CustomMwStep::Stmt(stmt) => {
                    parts.push(stmt.replace("__PYRIS_MW_", mw_prefix));
                }
                CustomMwStep::Guard { cond, res, is_throw } => {
                    let c = cond.replace("__PYRIS_MW_", mw_prefix);
                    if let Some(break_lbl) = fail_break_lbl.filter(|_| *is_throw) {
                        if c == "true" {
                            parts.push(format!("break {break_lbl};"));
                        } else {
                            parts.push(format!("if ({c}) break {break_lbl};"));
                        }
                    } else {
                        let ret_stmt = emit_custom_guard_return(
                            res,
                            *is_throw,
                            outer_refs,
                            mw_prefix,
                            head_aware,
                            header_pool,
                        )?;
                        if c == "true" {
                            parts.push(ret_stmt);
                        } else {
                            parts.push(format!("if ({c}) {ret_stmt}"));
                        }
                    }
                }
                CustomMwStep::SetVar { key, expr } => {
                    let val = expr.replace("__PYRIS_MW_", mw_prefix);
                    if let Some((_, var_name, _)) =
                        active_vars.iter().find(|(k, _, _)| k == key)
                    {
                        parts.push(format!("{var_name} = {val};"));
                    } else {
                        parts.push(format!("{val};"));
                    }
                }
                CustomMwStep::If { .. }
                | CustomMwStep::Try { .. }
                | CustomMwStep::Switch { .. }
                | CustomMwStep::Loop { .. } => {
                    parts.push(emit_custom_control_step_js(
                        step,
                        active_vars,
                        fail_break_lbl,
                        outer_refs,
                        header_pool,
                        mw_prefix,
                        head_aware,
                    )?);
                }
            }
        }
        Some(parts.join(" "))
    }

    match step {
        CustomMwStep::If {
            cond,
            then_steps,
            else_steps,
            ..
        } => {
            let cond_js = cond.replace("__PYRIS_MW_", mw_prefix);
            let then_js = emit_branch(
                then_steps,
                active_vars,
                fail_break_lbl,
                outer_refs,
                header_pool,
                mw_prefix,
                head_aware,
            )?;
            if else_steps.is_empty() {
                Some(format!("if ({cond_js}) {{ {then_js} }}"))
            } else {
                let else_js = emit_branch(
                    else_steps,
                    active_vars,
                    fail_break_lbl,
                    outer_refs,
                    header_pool,
                    mw_prefix,
                    head_aware,
                )?;
                Some(format!("if ({cond_js}) {{ {then_js} }} else {{ {else_js} }}"))
            }
        }
        CustomMwStep::Try {
            try_steps,
            catch_clause,
            finally_steps,
            ..
        } => {
            let try_js = emit_branch(
                try_steps,
                active_vars,
                fail_break_lbl,
                outer_refs,
                header_pool,
                mw_prefix,
                head_aware,
            )?;
            if catch_clause.is_none() && finally_steps.is_empty() {
                return Some(try_js);
            }
            let mut s = format!("try {{ {try_js} }}");
            if let Some((param, csteps)) = catch_clause {
                let catch_js = emit_branch(
                    csteps,
                    active_vars,
                    fail_break_lbl,
                    outer_refs,
                    header_pool,
                    mw_prefix,
                    head_aware,
                )?;
                if let Some(p) = param {
                    let pid = p.replace("__PYRIS_MW_", mw_prefix);
                    s.push_str(&format!(" catch ({pid}) {{ {catch_js} }}"));
                } else {
                    s.push_str(&format!(" catch {{ {catch_js} }}"));
                }
            }
            if !finally_steps.is_empty() {
                let fin_js = emit_branch(
                    finally_steps,
                    active_vars,
                    fail_break_lbl,
                    outer_refs,
                    header_pool,
                    mw_prefix,
                    head_aware,
                )?;
                s.push_str(&format!(" finally {{ {fin_js} }}"));
            }
            Some(s)
        }
        CustomMwStep::Switch {
            discriminant,
            cases,
            ..
        } => {
            let disc_js = discriminant.replace("__PYRIS_MW_", mw_prefix);
            let mut s = format!("switch ({disc_js}) {{");
            for (test_opt, csteps, has_break) in cases {
                match test_opt {
                    Some(t) => {
                        let t_js = t.replace("__PYRIS_MW_", mw_prefix);
                        s.push_str(&format!(" case {t_js}:"));
                    }
                    None => s.push_str(" default:"),
                }
                let body_js = emit_branch(
                    csteps,
                    active_vars,
                    fail_break_lbl,
                    outer_refs,
                    header_pool,
                    mw_prefix,
                    head_aware,
                )?;
                if !body_js.is_empty() {
                    if *has_break {
                        s.push_str(&format!(" {{ {body_js} break; }}"));
                    } else {
                        s.push_str(&format!(" {{ {body_js} }}"));
                    }
                } else if *has_break {
                    s.push_str(" break;");
                }
            }
            s.push_str(" }");
            Some(s)
        }
        CustomMwStep::Loop {
            header_prefix,
            body_steps,
            footer_suffix,
            ..
        } => {
            let hdr = header_prefix.replace("__PYRIS_MW_", mw_prefix);
            let body_js = emit_branch(
                body_steps,
                active_vars,
                fail_break_lbl,
                outer_refs,
                header_pool,
                mw_prefix,
                head_aware,
            )?;
            if footer_suffix.is_empty() {
                Some(format!("{hdr} {{ {body_js} }}"))
            } else {
                let ftr = footer_suffix.replace("__PYRIS_MW_", mw_prefix);
                Some(format!("{hdr} {{ {body_js} }} {ftr}"))
            }
        }
        _ => None,
    }
}

fn emit_custom_steps_in_some_branch(
    steps: &[CustomMwStep],
    has_user_call: bool,
    fail_break_lbl: Option<&str>,
    success_break_lbl: Option<&str>,
    outer_refs: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
    mw_prefix: &str,
    some_guard_vars: &[(String, String, Option<String>)],
) -> String {
    let mut parts = Vec::with_capacity(steps.len() + 1);
    for step in steps {
        match step {
            CustomMwStep::LocalConst { ident, expr } => {
                let name = ident.replace("__PYRIS_MW_", mw_prefix);
                let val = expr.replace("__PYRIS_MW_", mw_prefix);
                parts.push(format!("const {name} = {val};"));
            }
            CustomMwStep::DestructDecl {
                is_const,
                pattern_js,
                expr,
                ..
            } => {
                let kw = if *is_const { "const" } else { "let" };
                let pat = pattern_js.replace("__PYRIS_MW_", mw_prefix);
                let val = expr.replace("__PYRIS_MW_", mw_prefix);
                parts.push(format!("{kw} {pat} = {val};"));
            }
            CustomMwStep::Stmt(stmt) => {
                parts.push(stmt.replace("__PYRIS_MW_", mw_prefix));
            }
            CustomMwStep::Guard { cond, res, is_throw } => {
                let c = cond.replace("__PYRIS_MW_", mw_prefix);
                if let Some(break_lbl) = fail_break_lbl.filter(|_| *is_throw) {
                    parts.push(format!("if ({c}) break {break_lbl};"));
                } else if let Some(ret_stmt) = emit_custom_guard_return(
                    res,
                    *is_throw,
                    outer_refs,
                    mw_prefix,
                    false,
                    header_pool,
                ) {
                    parts.push(format!("if ({c}) {ret_stmt}"));
                }
            }
            CustomMwStep::SetVar { key, expr } => {
                let val = expr.replace("__PYRIS_MW_", mw_prefix);
                if let Some((_, var_name, _)) = some_guard_vars.iter().find(|(k, _, _)| k == key) {
                    parts.push(format!("{var_name} = {val};"));
                } else {
                    parts.push(format!("{val};"));
                }
            }
            CustomMwStep::If { .. }
            | CustomMwStep::Try { .. }
            | CustomMwStep::Switch { .. }
            | CustomMwStep::Loop { .. } => {
                if let Some(ctrl_js) = emit_custom_control_step_js(
                    step,
                    some_guard_vars,
                    fail_break_lbl,
                    outer_refs,
                    header_pool,
                    mw_prefix,
                    false,
                ) {
                    parts.push(ctrl_js);
                }
            }
        }
    }
    if let Some(ok_lbl) = success_break_lbl {
        parts.push(format!("break {ok_lbl};"));
    }
    let inner = parts.join(" ");
    match (fail_break_lbl, has_user_call) {
        (Some(b_lbl), true) if success_break_lbl.is_some() => {
            format!("{b_lbl}: {{ try {{ {inner} }} catch {{}} }}")
        }
        (Some(b_lbl), false) if success_break_lbl.is_some() => {
            format!("{b_lbl}: {{ {inner} }}")
        }
        (Some(b_lbl), true) => format!("try {{ {inner} }} catch {{ break {b_lbl}; }}"),
        _ => inner,
    }
}

pub(super) fn emit_some_guard_js(
    branches: &[SomeBranch],
    outer_refs: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
    uid: usize,
) -> String {
    emit_some_guard_js_with_jwt(branches, outer_refs, header_pool, uid, None, &[], true)
}

pub(super) fn emit_some_guard_js_with_jwt(
    branches: &[SomeBranch],
    outer_refs: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
    uid: usize,
    jwt_var: Option<&str>,
    some_guard_vars: &[(String, String, Option<String>)],
    declare_vars: bool,
) -> String {
    fn flatten_any<'a>(items: &'a [SomeBranch], out: &mut Vec<&'a SomeBranch>) {
        for item in items {
            if let SomeBranch::Any(sub) = item {
                flatten_any(sub, out);
            } else {
                out.push(item);
            }
        }
    }
    let mut flat = Vec::with_capacity(branches.len());
    flatten_any(branches, &mut flat);

    let lbl = format!("__pyris_some_{uid}");
    let mut body = Vec::with_capacity(flat.len());
    for (bi, b) in flat.iter().enumerate() {
        let is_last = bi + 1 == flat.len();
        match b {
            SomeBranch::Bearer(tok) => {
                let expected = format!("Bearer {tok}");
                if is_last {
                    let ret_no = emit_official_guard_return(
                        401,
                        "Unauthorized",
                        false,
                        vec![("www-authenticate".to_string(), "Bearer realm=\"\"".to_string())],
                        outer_refs,
                        header_pool,
                    );
                    let ret_fmt = emit_official_guard_return(
                        400,
                        "Bad Request",
                        false,
                        vec![(
                            "www-authenticate".to_string(),
                            "Bearer error=\"invalid_request\"".to_string(),
                        )],
                        outer_refs,
                        header_pool,
                    );
                    let ret_inv = emit_official_guard_return(
                        401,
                        "Unauthorized",
                        false,
                        vec![(
                            "www-authenticate".to_string(),
                            "Bearer error=\"invalid_token\"".to_string(),
                        )],
                        outer_refs,
                        header_pool,
                    );

                    let avar = format!("__pyris_sb_{uid}_{bi}");
                    body.push(format!(
                        "const {avar} = request.headers.get(\"authorization\"); if ({avar} !== {expected:?}) {{ if (!{avar}) {ret_no} if (!/^Bearer +[A-Za-z0-9._~+\\/-]+=*$/.test({avar})) {ret_fmt} {ret_inv} }}"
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
                    let escaped_realm = ba.realm.replace('\\', "\\\\").replace('"', "\\\"");
                    let ret_401 = emit_official_guard_return(
                        401,
                        &ba.invalid_message,
                        false,
                        vec![(
                            "www-authenticate".to_string(),
                            format!("Basic realm=\"{escaped_realm}\""),
                        )],
                        outer_refs,
                        header_pool,
                    );
                    body.push(format!(
                        "const {bvar} = request.headers.get(\"authorization\"); if ({fail_cond}) {ret_401}"
                    ));
                } else {
                    body.push(format!(
                        "const {bvar} = request.headers.get(\"authorization\"); if (!({fail_cond})) break {lbl};"
                    ));
                }
            }
            SomeBranch::Ip(ir) => {
                if is_last {
                    if let Some(js) = emit_ip_restriction_guard_js(
                        ir,
                        outer_refs,
                        outer_refs,
                        true,
                        header_pool,
                        uid * 32 + bi,
                    ) {
                        body.push(js);
                    }
                } else {
                    let raw_var = format!("__pyris_sipr_{uid}_{bi}");
                    let ip4_var = format!("__pyris_sip4_{uid}_{bi}");
                    let non_throw_custom = ir.on_error.as_ref().is_some_and(|oe| !oe.is_throw);
                    let mut rule_fail_parts = Vec::new();
                    let mut always_fail = false;
                    if !ir.deny_rules.is_empty() {
                        if ir.deny_rules.iter().any(|r| matches!(r, Ip4Rule::Wildcard)) {
                            always_fail = true;
                        } else {
                            let cond = format_ip4_rule_list(&ir.deny_rules, &ip4_var);
                            rule_fail_parts.push(format!("({ip4_var} >= 0 && ({cond}))"));
                        }
                    }
                    if !always_fail
                        && ir.has_allow_list
                        && !ir.allow_rules.iter().any(|r| matches!(r, Ip4Rule::Wildcard))
                    {
                        let cond = format_ip4_rule_list(&ir.allow_rules, &ip4_var);
                        rule_fail_parts.push(format!("({ip4_var} < 0 || !({cond}))"));
                    }
                    if non_throw_custom {
                        let addr_var = format!("__pyris_sipa_{uid}_{bi}");
                        let remote_var = format!("__pyris_siprem_{uid}_{bi}");
                        if let Some(blocked_stmt) = build_ip_blocked_stmt(
                            ir,
                            &raw_var,
                            &addr_var,
                            &remote_var,
                            outer_refs,
                            outer_refs,
                            true,
                            header_pool,
                        ) {
                            let setup = format!(
                                "const {raw_var} = {}; const {addr_var} = typeof {raw_var} === \"string\" ? {raw_var} : {raw_var}?.remote?.address; const {ip4_var} = __pyris_ip4({addr_var});",
                                ir.get_ip_expr
                            );
                            if always_fail {
                                body.push(format!(
                                    "{setup} if ({ip4_var} !== -1) {blocked_stmt}"
                                ));
                            } else if rule_fail_parts.is_empty() {
                                body.push(format!(
                                    "{setup} if ({ip4_var} !== -1) break {lbl};"
                                ));
                            } else {
                                let rule_fail = rule_fail_parts.join(" || ");
                                body.push(format!(
                                    "{setup} if ({ip4_var} !== -1) {{ if ({rule_fail}) {blocked_stmt} break {lbl}; }}"
                                ));
                            }
                        }
                    } else if !always_fail {
                        let mut fail_parts = vec![format!("{ip4_var} === -1")];
                        fail_parts.extend(rule_fail_parts);
                        let fail_cond = fail_parts.join(" || ");
                        let setup = format!(
                            "const {raw_var} = {}; const {ip4_var} = __pyris_ip4(typeof {raw_var} === \"string\" ? {raw_var} : {raw_var}?.remote?.address);",
                            ir.get_ip_expr
                        );
                        body.push(format!("{setup} if (!({fail_cond})) break {lbl};"));
                    }
                }
            }
            SomeBranch::Csrf(cg) => {
                if is_last {
                    let ret = emit_official_guard_return(
                        403,
                        "Forbidden",
                        false,
                        Vec::new(),
                        outer_refs,
                        header_pool,
                    );
                    body.push(emit_csrf_guard_js_with_ret(cg, &ret, false, uid * 32 + bi));
                } else if cg.has_callback() {
                    let branch_lbl = format!("__pyris_sb_{uid}_{bi}");
                    let check_js = emit_csrf_guard_js_with_ret(
                        cg,
                        &format!("break {branch_lbl};"),
                        false,
                        uid * 32 + bi,
                    );
                    if cg.has_user_call() {
                        body.push(format!(
                            "{branch_lbl}: {{ try {{ {check_js} break {lbl}; }} catch {{}} }}"
                        ));
                    } else {
                        body.push(format!("{branch_lbl}: {{ {check_js} break {lbl}; }}"));
                    }
                } else {
                    let fail_cond = csrf_fail_cond(cg, false);
                    body.push(format!("if (!({fail_cond})) break {lbl};"));
                }
            }
            SomeBranch::CustomSteps {
                steps,
                has_user_call,
                ..
            } => {
                let mw_prefix = format!("__pyris_smw_{uid}_{bi}_");
                let branch_lbl = format!("__pyris_sb_{uid}_{bi}");
                body.push(emit_custom_steps_in_some_branch(
                    steps,
                    *has_user_call,
                    (!is_last).then_some(branch_lbl.as_str()),
                    (!is_last).then_some(lbl.as_str()),
                    outer_refs,
                    header_pool,
                    &mw_prefix,
                    some_guard_vars,
                ));
            }
            SomeBranch::Jwt(jg) => {
                let suf = format!("s{uid}_{bi}");
                if is_last {
                    let (sync_js, async_js) =
                        emit_jwt_guard_parts(jg, &suf, outer_refs, header_pool);
                    let assign = match jwt_var {
                        Some(jv) => format!(" {jv} = __pyris_jwt_{suf};"),
                        None => String::new(),
                    };
                    body.push(format!("{sync_js} {async_js}{assign}"));
                } else {
                    let hdr_name = &jg.header_name;
                    let cookie_else = match &jg.cookie {
                        Some(ck) => {
                            format!(" else {{ __jt{suf} = __pyris_get_cookie(request, {ck:?}); }}")
                        }
                        None => String::new(),
                    };
                    let opts_expr = jwt_verify_opts_expr(jg);
                    let verify_call = jwt_verify_call_expr(jg, &format!("__jt{suf}"), &opts_expr);
                    let assign = match jwt_var {
                        Some(jv) => format!("{jv} = __jv{suf}; "),
                        None => String::new(),
                    };
                    body.push(format!(
                        "const __jc{suf} = request.headers.get({hdr_name:?}); let __jt{suf}; if (__jc{suf}) {{ const __jp{suf} = __jc{suf}.split(/\\s+/); if (__jp{suf}.length === 2 && __jp{suf}[0].toLowerCase() === \"bearer\") __jt{suf} = __jp{suf}[1]; }}{cookie_else} if (__jt{suf}) {{ const __jv{suf} = {verify_call}; if (__jv{suf}) {{ {assign}break {lbl}; }} }}"
                    ));
                }
            }
            SomeBranch::BodyLimit(bl) => {
                let max_sz = bl.max_size;
                let non_throw_custom = bl.on_error.as_ref().is_some_and(|oe| !oe.is_throw);
                if is_last {
                    let ret_413 = emit_body_limit_error_return(
                        bl,
                        outer_refs,
                        outer_refs,
                        false,
                        header_pool,
                    )
                    .unwrap_or_else(|| {
                        emit_official_guard_return(
                            413,
                            "Payload Too Large",
                            false,
                            Vec::new(),
                            outer_refs,
                            header_pool,
                        )
                    });
                    let bv = format!("__bl_{uid}_{bi}");
                    body.push(format!(
                        "if (request.body) {{ if (request.headers.has(\"content-length\") && !request.headers.has(\"transfer-encoding\")) {{ if (parseInt(request.headers.get(\"content-length\") || \"0\", 10) > {max_sz}) {ret_413} }} else {{ const {bv} = await __pyris_body_limit(request, {max_sz}); if ({bv} === null) {ret_413} request = {bv}; }} }}"
                    ));
                } else if non_throw_custom {
                    let ret_err = emit_body_limit_error_return(
                        bl,
                        outer_refs,
                        outer_refs,
                        false,
                        header_pool,
                    )
                    .unwrap_or_else(|| {
                        emit_official_guard_return(
                            413,
                            "Payload Too Large",
                            false,
                            Vec::new(),
                            outer_refs,
                            header_pool,
                        )
                    });
                    let bv = format!("__bl_{uid}_{bi}");
                    body.push(format!(
                        "if (!request.body) break {lbl}; if (request.headers.has(\"content-length\") && !request.headers.has(\"transfer-encoding\")) {{ if (parseInt(request.headers.get(\"content-length\") || \"0\", 10) > {max_sz}) {ret_err} break {lbl}; }} else {{ const {bv} = await __pyris_body_limit(request, {max_sz}); if ({bv} === null) {ret_err} request = {bv}; break {lbl}; }}"
                    ));
                } else {
                    let bv = format!("__bl_{uid}_{bi}");
                    body.push(format!(
                        "if (!request.body) break {lbl}; if (request.headers.has(\"content-length\") && !request.headers.has(\"transfer-encoding\")) {{ if (parseInt(request.headers.get(\"content-length\") || \"0\", 10) <= {max_sz}) break {lbl}; }} else {{ const {bv} = await __pyris_body_limit(request, {max_sz}); if ({bv} !== null) {{ request = {bv}; break {lbl}; }} }}"
                    ));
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
            SomeBranch::Any(_) => {}
            SomeBranch::All(sub_branches) => {
                if is_last {
                    for (si, sub) in sub_branches.iter().enumerate() {
                        body.push(emit_some_guard_js_with_jwt(
                            std::slice::from_ref(sub),
                            outer_refs,
                            header_pool,
                            uid * 32 + bi * 8 + si + 1,
                            jwt_var,
                            some_guard_vars,
                            false,
                        ));
                    }
                } else {
                    let inner_lbl = format!("__pyris_all_{uid}_{bi}");
                    let mut inner_checks = Vec::with_capacity(sub_branches.len() + 1);
                    for (si, sub) in sub_branches.iter().enumerate() {
                        match sub {
                            SomeBranch::Bearer(tok) => {
                                let expected = format!("Bearer {tok}");
                                inner_checks.push(format!(
                                    "if (request.headers.get(\"authorization\") !== {expected:?}) break {inner_lbl};"
                                ));
                            }
                            SomeBranch::Basic(ba) => {
                                let bvar = format!("__pyris_aba_{uid}_{bi}_{si}");
                                let expected_full = format!("Basic {}", ba.expected_b64);
                                let expected_b64 = &ba.expected_b64;
                                inner_checks.push(format!(
                                    "const {bvar} = request.headers.get(\"authorization\"); if ({bvar} !== {expected_full:?} && (!{bvar} || !__BASIC_AUTH_RE.test({bvar}) || {bvar}.trim().slice(5).trim() !== {expected_b64:?})) break {inner_lbl};"
                                ));
                            }
                            SomeBranch::Csrf(cg) => {
                                if cg.has_callback() {
                                    let check_js = emit_csrf_guard_js_with_ret(
                                        cg,
                                        &format!("break {inner_lbl};"),
                                        false,
                                        uid * 64 + bi * 8 + si,
                                    );
                                    if cg.has_user_call() {
                                        inner_checks.push(format!(
                                            "try {{ {check_js} }} catch {{ break {inner_lbl}; }}"
                                        ));
                                    } else {
                                        inner_checks.push(check_js);
                                    }
                                } else {
                                    let fail_cond = csrf_fail_cond(cg, false);
                                    inner_checks
                                        .push(format!("if ({fail_cond}) break {inner_lbl};"));
                                }
                            }
                            SomeBranch::CustomSteps {
                                steps,
                                has_user_call,
                                ..
                            } => {
                                let mw_prefix = format!("__pyris_asmw_{uid}_{bi}_{si}_");
                                inner_checks.push(emit_custom_steps_in_some_branch(
                                    steps,
                                    *has_user_call,
                                    Some(inner_lbl.as_str()),
                                    None,
                                    outer_refs,
                                    header_pool,
                                    &mw_prefix,
                                    some_guard_vars,
                                ));
                            }
                            SomeBranch::BodyLimit(bl) => {
                                let max_sz = bl.max_size;
                                let bv = format!("__abl_{uid}_{bi}_{si}");
                                inner_checks.push(format!(
                                    "if (request.body) {{ if (request.headers.has(\"content-length\") && !request.headers.has(\"transfer-encoding\")) {{ if (parseInt(request.headers.get(\"content-length\") || \"0\", 10) > {max_sz}) break {inner_lbl}; }} else {{ const {bv} = await __pyris_body_limit(request, {max_sz}); if ({bv} === null) break {inner_lbl}; request = {bv}; }} }}"
                                ));
                            }
                            SomeBranch::Pred(expr_js) => {
                                inner_checks.push(format!(
                                    "if (({expr_js}) !== true) break {inner_lbl};"
                                ));
                            }
                            _ => {
                                inner_checks.push(format!("break {inner_lbl};"));
                            }
                        }
                    }
                    inner_checks.push(format!("break {lbl};"));
                    body.push(format!("{inner_lbl}: {{ {} }}", inner_checks.join(" ")));
                }
            }
        }
    }
    let mut decl_prefix = String::new();
    if declare_vars {
        if let Some(jv) = jwt_var {
            decl_prefix.push_str(&format!("let {jv}; "));
        }
        if !some_guard_vars.is_empty() {
            let mut branch_keys: Vec<String> = Vec::new();
            for b in branches {
                b.collect_set_var_keys(&mut branch_keys);
            }
            for (key, var_name, init_opt) in some_guard_vars {
                if branch_keys.iter().any(|k| k == key) {
                    if let Some(init) = init_opt {
                        decl_prefix.push_str(&format!("let {var_name} = {init}; "));
                    } else {
                        decl_prefix.push_str(&format!("let {var_name}; "));
                    }
                }
            }
        }
    }
    if flat.len() <= 1 {
        format!("{decl_prefix}{}", body.join(" "))
    } else {
        format!("{decl_prefix}{lbl}: {{ {} }}", body.join(" "))
    }
}

pub(super) fn emit_method_override_guard_parts(
    mo: &MethodOverrideMw,
    uid: usize,
    skip_get_check: bool,
) -> (Option<String>, Option<String>) {
    let (not_get_prefix, not_get_suffix) = match (skip_get_check, &mo.skip_cond) {
        (true, None) => (String::new(), ""),
        (false, None) => ("if (method !== \"GET\") { ".to_string(), " }"),
        (true, Some(cond)) => (format!("if (!(({cond}) === true)) {{ "), " }"),
        (false, Some(cond)) => (
            format!("if (method !== \"GET\" && !(({cond}) === true)) {{ "),
            " }",
        ),
    };
    match &mo.mode {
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

pub(super) fn csrf_fail_cond(cg: &CsrfGuard, skip_method_check: bool) -> String {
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

pub(super) fn emit_csrf_guard_js_with_ret(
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

pub(super) fn emit_csrf_guard_js(cg: &CsrfGuard, ret_403: &str, skip_method_check: bool) -> String {
    emit_csrf_guard_js_with_ret(cg, ret_403, skip_method_check, 0)
}
