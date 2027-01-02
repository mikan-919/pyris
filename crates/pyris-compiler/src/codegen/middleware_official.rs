//! Official Hono built-in middleware factory extractors extracted from `middleware_fusion.rs`.

use oxc_span::GetSpan;

use super::middleware_bindings::{
    CspValue, OfficialMwBindings, encode_base64, parse_csp_object,
};
use super::middleware_custom::parse_hono_validator_fn;
use super::middleware_types::*;

fn extract_method_callback_expr(
    prop: &oxc_ast::ast::ObjectPropertyKind<'_>,
    expected_key: &str,
    wrapped: &str,
    allow_async: bool,
) -> Option<String> {
    use oxc_ast::ast::{ObjectMethodKind, ObjectPropertyKind, PropertyKey};
    let ObjectPropertyKind::MethodProperty(m) = prop else {
        return None;
    };
    if m.kind != ObjectMethodKind::Method
        || m.value.generator
        || (!allow_async && m.value.r#async)
    {
        return None;
    }
    let key = match &m.key {
        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str()?,
        _ => return None,
    };
    if key != expected_key {
        return None;
    }
    let sp = m.value.span;
    let raw = wrapped[sp.start as usize..sp.end as usize].trim();
    Some(if m.value.r#async {
        format!("async function{raw}")
    } else {
        format!("function{raw}")
    })
}

fn extract_value_callback_expr(
    value: &oxc_ast::ast::Expression<'_>,
    wrapped: &str,
    allow_async: bool,
) -> Option<Option<String>> {
    use oxc_ast::ast::{Expression, UnaryOperator};
    let inner = value.get_inner_expression();
    if matches!(inner, Expression::Identifier(id) if id.name.as_str() == "undefined")
        || matches!(inner, Expression::UnaryExpression(u) if u.operator == UnaryOperator::Void)
    {
        return Some(None);
    }
    let sp = inner.span();
    let raw = wrapped[sp.start as usize..sp.end as usize].trim();
    let expr = match inner {
        Expression::FunctionExpression(fn_ex) => {
            if fn_ex.generator || (!allow_async && fn_ex.r#async) {
                return None;
            }
            if raw.starts_with('(') {
                if fn_ex.r#async {
                    format!("async function{raw}")
                } else {
                    format!("function{raw}")
                }
            } else {
                raw.to_string()
            }
        }
        Expression::ArrowFunctionExpression(arrow) => {
            if !allow_async && arrow.r#async {
                return None;
            }
            raw.to_string()
        }
        Expression::Identifier(_) | Expression::StaticMemberExpression(_) => raw.to_string(),
        _ => return None,
    };
    Some(Some(expr))
}

pub(super) fn extract_official_middleware_call(
    call: &oxc_ast::ast::CallExpression<'_>,
    wrapped: &str,
    official: &OfficialMwBindings,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, ObjectPropertyKind, PropertyKey, Statement,
    };
        if let Expression::Identifier(callee) = &call.callee {
            let name = callee.name.as_str();
            if official.powered_by.contains(name) {
                if call.arguments.is_empty() {
                    return Some(StaticHeaderMw {
                        post: vec![("x-powered-by".to_string(), "Hono".to_string())],
                        ..Default::default()
                    });
                }
                if call.arguments.len() == 1 {
                    if let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    {
                        let mut server_name: Option<String> = None;
                        let mut valid = true;
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                valid = false;
                                break;
                            };
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => {
                                    valid = false;
                                    break;
                                }
                            };
                            if key == "serverName" {
                                if let Some(v) = official.resolve_const_str(&p.value) {
                                    server_name = Some(v.to_string());
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else {
                                valid = false;
                                break;
                            }
                        }
                        if valid {
                            return Some(StaticHeaderMw {
                                post: vec![(
                                    "x-powered-by".to_string(),
                                    server_name.unwrap_or_else(|| "Hono".to_string()),
                                )],
                                ..Default::default()
                            });
                        }
                    }
                }
                return None;
            }
            // Official `secureHeaders()` and `secureHeaders({ ... })` from `hono/secure-headers`
            if official.secure_headers.contains(name) && call.arguments.len() <= 1 {
                const HEADERS_SPEC: [(&str, &str, &str, bool); 12] = [
                    ("crossOriginEmbedderPolicy", "cross-origin-embedder-policy", "require-corp", false),
                    ("crossOriginResourcePolicy", "cross-origin-resource-policy", "same-origin", true),
                    ("crossOriginOpenerPolicy", "cross-origin-opener-policy", "same-origin", true),
                    ("originAgentCluster", "origin-agent-cluster", "?1", true),
                    ("referrerPolicy", "referrer-policy", "no-referrer", true),
                    ("strictTransportSecurity", "strict-transport-security", "max-age=15552000; includeSubDomains", true),
                    ("xContentTypeOptions", "x-content-type-options", "nosniff", true),
                    ("xDnsPrefetchControl", "x-dns-prefetch-control", "off", true),
                    ("xDownloadOptions", "x-download-options", "noopen", true),
                    ("xFrameOptions", "x-frame-options", "SAMEORIGIN", true),
                    ("xPermittedCrossDomainPolicies", "x-permitted-cross-domain-policies", "none", true),
                    ("xXssProtection", "x-xss-protection", "0", true),
                ];
                let mut hdr_vals: Vec<Option<String>> = HEADERS_SPEC
                    .iter()
                    .map(|(_, _, def_val, enabled)| {
                        if *enabled {
                            Some((*def_val).to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                let mut remove_powered_by = true;
                let mut csp: Option<CspValue> = None;
                let mut csp_ro: Option<CspValue> = None;
                let mut valid = true;

                if call.arguments.len() == 1 {
                    if let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    {
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                valid = false;
                                break;
                            };
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => {
                                    valid = false;
                                    break;
                                }
                            };
                            if let Some(idx) =
                                HEADERS_SPEC.iter().position(|(opt, _, _, _)| *opt == key)
                            {
                                match &p.value {
                                    Expression::BooleanLiteral(b) => {
                                        hdr_vals[idx] = if b.value {
                                            Some(HEADERS_SPEC[idx].2.to_string())
                                        } else {
                                            None
                                        };
                                    }
                                    Expression::StringLiteral(s) => {
                                        if let Some(v) = s.value.as_str() {
                                            hdr_vals[idx] = Some(v.to_string());
                                        } else {
                                            valid = false;
                                            break;
                                        }
                                    }
                                    _ => {
                                        valid = false;
                                        break;
                                    }
                                }
                            } else if key == "removePoweredBy" {
                                if let Expression::BooleanLiteral(b) = &p.value {
                                    remove_powered_by = b.value;
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else if key == "overwrite" {
                                if !matches!(&p.value, Expression::BooleanLiteral(b) if b.value) {
                                    valid = false;
                                    break;
                                }
                            } else if key == "contentSecurityPolicy" {
                                if let Expression::ObjectExpression(csp_obj) = &p.value {
                                    if let Some(val) = parse_csp_object(
                                        csp_obj,
                                        official,
                                        "__PYRIS_MW_nonce",
                                        &wrapped,
                                    ) {
                                        csp = Some(val);
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else if key == "contentSecurityPolicyReportOnly" {
                                if let Expression::ObjectExpression(csp_obj) = &p.value {
                                    if let Some(val) = parse_csp_object(
                                        csp_obj,
                                        official,
                                        "__PYRIS_MW_nonce",
                                        &wrapped,
                                    ) {
                                        csp_ro = Some(val);
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else {
                                valid = false;
                                break;
                            }
                        }
                    } else {
                        valid = false;
                    }
                }
                if valid {
                    let mut post = Vec::new();
                    for (idx, val_opt) in hdr_vals.into_iter().enumerate() {
                        if let Some(v) = val_opt {
                            post.push((HEADERS_SPEC[idx].1.to_string(), v));
                        }
                    }
                    let mut custom_steps = Vec::new();
                    let mut custom_post_steps = Vec::new();
                    let mut custom_steps_has_user_call = false;
                    let uses_nonce = matches!(
                        csp,
                        Some(CspValue::Dynamic {
                            uses_nonce: true,
                            ..
                        })
                    ) || matches!(
                        csp_ro,
                        Some(CspValue::Dynamic {
                            uses_nonce: true,
                            ..
                        })
                    );
                    if uses_nonce {
                        let outer_nonce_ph =
                            super::inliner_placeholder::encode_mw_var_placeholder(
                                "secureHeadersNonce",
                            );
                        custom_steps.push(CustomMwStep::LocalConst {
                            ident: "__PYRIS_MW_nonce".to_string(),
                            expr: format!("({outer_nonce_ph} || __pyris_nonce())"),
                        });
                        custom_steps.push(CustomMwStep::SetVar {
                            key: "secureHeadersNonce".to_string(),
                            expr: "__PYRIS_MW_nonce".to_string(),
                        });
                    }
                    if let Some(v) = csp {
                        match v {
                            CspValue::Static(s) => {
                                post.push(("content-security-policy".to_string(), s));
                            }
                            CspValue::Dynamic {
                                expr,
                                has_user_call,
                                ..
                            } => {
                                custom_steps_has_user_call |= has_user_call;
                                custom_steps.push(CustomMwStep::LocalConst {
                                    ident: "__PYRIS_MW_csp".to_string(),
                                    expr,
                                });
                                custom_post_steps.push(CustomPostStep::SetHeader {
                                    key_expr: "\"content-security-policy\"".to_string(),
                                    val_expr: "__PYRIS_MW_csp".to_string(),
                                    append: false,
                                });
                            }
                        }
                    }
                    if let Some(v) = csp_ro {
                        match v {
                            CspValue::Static(s) => {
                                post.push(("content-security-policy-report-only".to_string(), s));
                            }
                            CspValue::Dynamic {
                                expr,
                                has_user_call,
                                ..
                            } => {
                                custom_steps_has_user_call |= has_user_call;
                                custom_steps.push(CustomMwStep::LocalConst {
                                    ident: "__PYRIS_MW_csp_ro".to_string(),
                                    expr,
                                });
                                custom_post_steps.push(CustomPostStep::SetHeader {
                                    key_expr: "\"content-security-policy-report-only\"".to_string(),
                                    val_expr: "__PYRIS_MW_csp_ro".to_string(),
                                    append: false,
                                });
                            }
                        }
                    }
                    return Some(StaticHeaderMw {
                        post,
                        post_delete: if remove_powered_by {
                            vec!["x-powered-by".into()]
                        } else {
                            Vec::new()
                        },
                        custom_steps,
                        custom_steps_has_user_call,
                        custom_post_steps,
                        ..Default::default()
                    });
                }
                return None;
            }
            // Round 25: Full official `cors(options?)` from `hono/cors` AOT fusion (non-OPTIONS + OPTIONS preflight)
            if official.cors.contains(name) && call.arguments.len() <= 1 {
                let mut origin = CorsOrigin::Any;
                let mut allow_methods = "GET,HEAD,PUT,POST,DELETE,PATCH,QUERY".to_string();
                let mut allow_methods_cb = None;
                let mut allow_headers: Option<String> = None;
                let mut expose_headers: Option<String> = None;
                let mut credentials = false;
                let mut max_age: Option<i64> = None;
                let mut valid = true;

                if let Some(arg0) = call.arguments.first() {
                    if let Some(Expression::ObjectExpression(obj)) = arg0.as_expression() {
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                valid = false;
                                break;
                            };
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => "",
                            };
                            match key {
                                "origin" => {
                                    if let Some(v) = official.resolve_const_str(&p.value) {
                                        origin = if v == "*" {
                                            CorsOrigin::Any
                                        } else {
                                            CorsOrigin::Single(v.to_string())
                                        };
                                    } else if let Some(list) = official.resolve_const_str_array(&p.value) {
                                        origin = CorsOrigin::List(list);
                                    } else if let Some(cb) = super::inliner::rewrite_mw_callback_fn(
                                        &p.value,
                                        &["__PYRIS_CORS_ORIGIN__"],
                                        Some(official),
                                        &wrapped,
                                    ) {
                                        origin = CorsOrigin::Dynamic {
                                            expr_js: cb.expr_js,
                                            is_async: cb.is_async,
                                            has_user_call: cb.has_user_call,
                                        };
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "allowMethods" => {
                                    if let Some(list) = official.resolve_const_str_array(&p.value) {
                                        allow_methods = list.join(",");
                                        allow_methods_cb = None;
                                    } else if let Some(cb) = super::inliner::rewrite_mw_callback_fn(
                                        &p.value,
                                        &["__PYRIS_CORS_ORIGIN__"],
                                        Some(official),
                                        &wrapped,
                                    ) {
                                        allow_methods.clear();
                                        allow_methods_cb = Some(cb);
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "allowHeaders" => {
                                    if let Some(list) = official.resolve_const_str_array(&p.value) {
                                        allow_headers = if list.is_empty() {
                                            None
                                        } else {
                                            Some(list.join(","))
                                        };
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "exposeHeaders" => {
                                    if let Some(list) = official.resolve_const_str_array(&p.value) {
                                        expose_headers = if list.is_empty() {
                                            None
                                        } else {
                                            Some(list.join(","))
                                        };
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "credentials" => {
                                    if let Expression::BooleanLiteral(b) = &p.value {
                                        credentials = b.value;
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "maxAge" => {
                                    if let Some(v) = official.resolve_const_u64(&p.value) {
                                        if let Ok(iv) = i64::try_from(v) {
                                            max_age = Some(iv);
                                        } else {
                                            valid = false;
                                            break;
                                        }
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                _ => {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                    } else {
                        valid = false;
                    }
                }
                if valid {
                    return Some(StaticHeaderMw {
                        cors: Some(CorsMw {
                            origin,
                            allow_methods,
                            allow_methods_cb,
                            allow_headers,
                            expose_headers,
                            credentials,
                            max_age,
                            skip_cond: None,
                            omit_vary: false,
                        }),
                        ..Default::default()
                    });
                }
                return None;
            }
            // Optimization 45 & v1.1.0: Official `bearerAuth({ token | verifyToken, realm?, prefix?, headerName?, ... })`
            if official.bearer_auth.contains(name) && call.arguments.len() == 1 {
                if let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression() {
                    if obj.properties.len() == 1 {
                        if let ObjectPropertyKind::ObjectProperty(p) = &obj.properties[0] {
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => "",
                            };
                            if key == "token" {
                                if let Some(tok) = official.resolve_const_str(&p.value) {
                                    return Some(StaticHeaderMw {
                                        bearer_tokens: vec![tok.to_string()],
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                    return super::middleware_auth::extract_bearer_auth_extended(obj, official, &wrapped);
                }
                return None;
            }
            // Round 13 & v1.1.0: Official `basicAuth({ username/password | verifyUser, realm?, invalidUserMessage?, onAuthSuccess? })`
            if official.basic_auth.contains(name) && call.arguments.len() == 1 {
                if let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression() {
                    let mut username: Option<String> = None;
                    let mut password: Option<String> = None;
                    let mut realm: Option<String> = None;
                    let mut invalid_message: Option<String> = None;
                    let mut valid_static = true;
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            valid_static = false;
                            break;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str().unwrap_or("")
                            }
                            _ => {
                                valid_static = false;
                                break;
                            }
                        };
                        let Some(val) = official.resolve_const_str(&p.value) else {
                            valid_static = false;
                            break;
                        };
                        match key {
                            "username" => username = Some(val.to_string()),
                            "password" => password = Some(val.to_string()),
                            "realm" => realm = Some(val.to_string()),
                            "invalidUserMessage" => invalid_message = Some(val.to_string()),
                            _ => {
                                valid_static = false;
                                break;
                            }
                        }
                    }
                    if valid_static {
                        if let (Some(u), Some(p)) = (username, password) {
                            let expected_b64 = encode_base64(format!("{u}:{p}").as_bytes());
                            return Some(StaticHeaderMw {
                                basic_auths: vec![BasicAuthGuard {
                                    expected_b64,
                                    realm: realm.unwrap_or_else(|| "Secure Area".to_string()),
                                    invalid_message: invalid_message
                                        .unwrap_or_else(|| "Unauthorized".to_string()),
                                }],
                                ..Default::default()
                            });
                        }
                    }
                    return super::middleware_auth::extract_basic_auth_extended(obj, official, &wrapped);
                }
                return None;
            } else if official.zod_validator.contains(name) {
                let guard = super::zod_validator::parse_zod_validator(call, official, &wrapped)?;
                return Some(StaticHeaderMw {
                    z_validators: vec![guard],
                    ..Default::default()
                });
            } else if official.hono_validator.contains(name) {
                if call.arguments.len() != 2 {
                    return None;
                }
                let Some(Expression::StringLiteral(target_lit)) =
                    call.arguments[0].as_expression()
                else {
                    return None;
                };
                let target = target_lit.value.as_str()?;
                if !matches!(target, "json" | "query" | "param" | "header" | "cookie") {
                    return None;
                }
                let fn_arg = call.arguments[1].as_expression()?;
                let guard = parse_hono_validator_fn(target, fn_arg, official, &wrapped)?;
                return Some(StaticHeaderMw {
                    hono_validators: vec![guard],
                    ..Default::default()
                });
            } else if official.csrf.contains(name) && call.arguments.len() <= 1 {
                const VALID_SFS: [&str; 4] = ["same-origin", "same-site", "none", "cross-site"];
                let parse_str_or_arr = |e: &Expression<'_>| -> Option<Vec<String>> {
                    match e {
                        Expression::StringLiteral(s) => Some(vec![s.value.as_str()?.to_string()]),
                        Expression::ArrayExpression(arr) => {
                            let mut vals = Vec::with_capacity(arr.elements.len());
                            for el in &arr.elements {
                                let oxc_ast::ast::ArrayExpressionElement::StringLiteral(s) = el else {
                                    return None;
                                };
                                vals.push(s.value.as_str()?.to_string());
                            }
                            Some(vals)
                        }
                        _ => None,
                    }
                };
                let mut origins: Option<Vec<String>> = None;
                let mut origin_cb: Option<super::inliner::MwCallbackExpr> = None;
                let mut sec_fetch_sites: Option<Vec<String>> = None;
                let mut sec_fetch_site_cb: Option<super::inliner::MwCallbackExpr> = None;
                if call.arguments.len() == 1 {
                    let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    else {
                        return None;
                    };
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
                        match key {
                            "origin" => {
                                if let Some(list) = parse_str_or_arr(&p.value) {
                                    origins = Some(list);
                                    origin_cb = None;
                                } else {
                                    let cb = super::inliner::rewrite_mw_callback_fn(
                                        &p.value,
                                        &["__PYRIS_CSRF_ORIGIN__"],
                                        Some(official),
                                        &wrapped,
                                    )?;
                                    origin_cb = Some(cb);
                                    origins = None;
                                }
                            }
                            "secFetchSite" => {
                                if let Some(raw) = parse_str_or_arr(&p.value) {
                                    let filtered: Vec<String> = raw
                                        .into_iter()
                                        .filter(|v| VALID_SFS.contains(&v.as_str()))
                                        .collect();
                                    sec_fetch_sites = Some(filtered);
                                    sec_fetch_site_cb = None;
                                } else {
                                    let cb = super::inliner::rewrite_mw_callback_fn(
                                        &p.value,
                                        &["__PYRIS_CSRF_SFS__"],
                                        Some(official),
                                        &wrapped,
                                    )?;
                                    sec_fetch_site_cb = Some(cb);
                                    sec_fetch_sites = None;
                                }
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    csrf_guards: vec![CsrfGuard {
                        origins,
                        origin_cb,
                        sec_fetch_sites: sec_fetch_sites
                            .unwrap_or_else(|| vec!["same-origin".to_string()]),
                        sec_fetch_site_cb,
                    }],
                    ..Default::default()
                });
            } else if official.request_id.contains(name) && call.arguments.len() <= 1 {
                let mut limit_length: usize = 255;
                let mut header_name: Option<String> = Some("X-Request-Id".to_string());
                let mut generator_cb = None;
                if call.arguments.len() == 1 {
                    let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    else {
                        return None;
                    };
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
                        match key {
                            "limitLength" => {
                                let v = official.resolve_const_u64(&p.value)?;
                                limit_length = usize::try_from(v).ok()?;
                            }
                            "headerName" => {
                                let v = official.resolve_const_str(&p.value)?;
                                header_name = if v.is_empty() {
                                    None
                                } else {
                                    Some(v.to_string())
                                };
                            }
                            "generator" => {
                                if matches!(&p.value, Expression::Identifier(id) if id.name == "undefined")
                                {
                                    generator_cb = None;
                                } else {
                                    let cb = super::inliner::rewrite_sync_mw_callback_fn(
                                        &p.value,
                                        &[],
                                        Some(official),
                                        wrapped,
                                    )?;
                                    generator_cb = Some(cb);
                                }
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    request_ids: vec![RequestIdMw {
                        limit_length,
                        header_name,
                        generator_cb,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.trim_trailing_slash.contains(name)
                || official.append_trailing_slash.contains(name)
            {
                let kind = if official.trim_trailing_slash.contains(name) {
                    TrailingSlashKind::Trim
                } else {
                    TrailingSlashKind::Append
                };
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut always_redirect = false;
                let mut skip_fn_expr: Option<String> = None;
                if let Some(arg0) = call.arguments.first() {
                    let Some(Expression::ObjectExpression(obj)) = arg0.as_expression() else {
                        return None;
                    };
                    for prop in &obj.properties {
                        if kind == TrailingSlashKind::Append
                            && matches!(prop, ObjectPropertyKind::MethodProperty(_))
                        {
                            skip_fn_expr = Some(extract_method_callback_expr(
                                prop, "skip", &wrapped, false,
                            )?);
                            continue;
                        }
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
                        match key {
                            "alwaysRedirect" => match p.value.get_inner_expression() {
                                Expression::BooleanLiteral(b) => always_redirect = b.value,
                                Expression::Identifier(id) if id.name.as_str() == "undefined" => {
                                    always_redirect = false;
                                }
                                Expression::UnaryExpression(u)
                                    if u.operator == oxc_ast::ast::UnaryOperator::Void =>
                                {
                                    always_redirect = false;
                                }
                                _ => return None,
                            },
                            "skip" if kind == TrailingSlashKind::Append => {
                                skip_fn_expr =
                                    extract_value_callback_expr(&p.value, &wrapped, false)?;
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    trailing_slashes: vec![TrailingSlashMw {
                        kind,
                        always_redirect,
                        skip_cond: None,
                        skip_fn_expr,
                    }],
                    ..Default::default()
                });
            }
            if official.body_limit.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression()
                else {
                    return None;
                };
                let mut max_size: Option<u64> = None;
                let mut on_error: Option<BodyLimitOnError> = None;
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
                    match key {
                        "maxSize" => {
                            max_size = official.resolve_const_u64(&p.value);
                            if max_size.is_none() {
                                return None;
                            }
                        }
                        "onError" => {
                            let inner = p.value.get_inner_expression();
                            if matches!(inner, Expression::Identifier(id) if id.name.as_str() == "undefined") {
                                on_error = None;
                            } else {
                                let (res, has_user_call, is_throw) =
                                    super::inliner_types::parse_mw_error_response_fn(
                                        &p.value,
                                        Some(official),
                                        wrapped,
                                    )?;
                                on_error = Some(BodyLimitOnError {
                                    res,
                                    has_user_call,
                                    is_throw,
                                });
                            }
                        }
                        _ => return None,
                    }
                }
                let max_size = max_size?;
                return Some(StaticHeaderMw {
                    body_limits: vec![BodyLimitGuard { max_size, on_error }],
                    ..Default::default()
                });
            }
            if official.logger.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let fn_expr = if call.arguments.is_empty() {
                    "console.log".to_string()
                } else {
                    let arg_expr = call.arguments[0].as_expression()?;
                    let sp = arg_expr.span();
                    wrapped[sp.start as usize..sp.end as usize].trim().to_string()
                };
                return Some(StaticHeaderMw {
                    loggers: vec![LoggerMw {
                        fn_expr,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.timeout.contains(name) {
                if call.arguments.is_empty() || call.arguments.len() > 2 {
                    return None;
                }
                let arg_expr = call.arguments[0].as_expression()?;
                let duration_ms = official.resolve_const_u64(arg_expr)?;
                if duration_ms == 0 {
                    return None;
                }
                let custom_exception = if let Some(ex_arg) = call.arguments.get(1) {
                    let ex_expr = ex_arg.as_expression()?.get_inner_expression();
                    if matches!(ex_expr, Expression::Identifier(id) if id.name.as_str() == "undefined")
                    {
                        None
                    } else {
                        let (res, has_user_call) =
                            super::inliner_types::parse_timeout_exception_arg(
                                ex_expr,
                                Some(official),
                                wrapped,
                            )?;
                        Some(super::middleware_types::TimeoutCustomException {
                            res,
                            has_user_call,
                        })
                    }
                } else {
                    None
                };
                return Some(StaticHeaderMw {
                    timeouts: vec![TimeoutMw {
                        duration_ms,
                        custom_exception,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.timing.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut total = true;
                let mut total_description = "Total Response Time".to_string();
                let mut auto_end = true;
                let mut enabled = true;
                let mut enabled_cb = None;
                let mut cross_origin: Option<String> = None;
                let mut cross_origin_cb = None;
                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "total" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                total = b.value;
                            }
                            "totalDescription" => {
                                total_description =
                                    official.resolve_const_str(&p.value)?.to_string();
                            }
                            "autoEnd" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                auto_end = b.value;
                            }
                            "enabled" => match &p.value {
                                Expression::BooleanLiteral(b) => {
                                    enabled = b.value;
                                    enabled_cb = None;
                                }
                                other => {
                                    let cb = super::inliner_mw::rewrite_sync_mw_callback_fn(
                                        other,
                                        &[],
                                        Some(official),
                                        wrapped,
                                    )?;
                                    enabled = true;
                                    enabled_cb = Some(cb);
                                }
                            },
                            "crossOrigin" => match &p.value {
                                Expression::BooleanLiteral(b) => {
                                    cross_origin = if b.value { Some("*".to_string()) } else { None };
                                    cross_origin_cb = None;
                                }
                                other => {
                                    if let Some(sv) = official.resolve_const_str(other) {
                                        cross_origin =
                                            if sv.is_empty() { None } else { Some(sv.to_string()) };
                                        cross_origin_cb = None;
                                    } else {
                                        let cb = super::inliner_mw::rewrite_sync_mw_callback_fn(
                                            other,
                                            &[],
                                            Some(official),
                                            wrapped,
                                        )?;
                                        cross_origin = None;
                                        cross_origin_cb = Some(cb);
                                    }
                                }
                            },
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    timings: vec![TimingMw {
                        total,
                        total_description,
                        auto_end,
                        enabled,
                        enabled_cb,
                        cross_origin,
                        cross_origin_cb,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.etag.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut weak = false;
                let mut retained_headers: Option<Vec<String>> = None;
                let mut generate_digest_expr: Option<String> = None;
                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        if matches!(prop, ObjectPropertyKind::MethodProperty(_)) {
                            generate_digest_expr = Some(extract_method_callback_expr(
                                prop,
                                "generateDigest",
                                &wrapped,
                                true,
                            )?);
                            continue;
                        }
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "weak" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                weak = b.value;
                            }
                            "retainedHeaders" => {
                                let list = official.resolve_const_str_array(&p.value)?;
                                retained_headers =
                                    Some(list.into_iter().map(|s| s.to_ascii_lowercase()).collect());
                            }
                            "generateDigest" => {
                                generate_digest_expr =
                                    extract_value_callback_expr(&p.value, &wrapped, true)?;
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    etags: vec![EtagMw {
                        weak,
                        retained_headers,
                        generate_digest_expr,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.compress.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut encoding: Option<String> = None;
                let mut threshold: u64 = 1024;
                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "encoding" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                let v = s.value.as_str()?;
                                if v != "gzip" && v != "deflate" {
                                    return None;
                                }
                                encoding = Some(v.to_string());
                            }
                            "threshold" => {
                                threshold = official.resolve_const_u64(&p.value)?;
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    compresses: vec![CompressMw {
                        encoding,
                        threshold,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.cache.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let Expression::ObjectExpression(obj) = call.arguments[0].as_expression()? else {
                    return None;
                };
                let mut cache_name: Option<String> = None;
                let mut cache_name_cb = None;
                let mut key_generator_cb = None;
                let mut wait = false;
                let mut cache_control: Vec<(String, Option<String>)> = Vec::new();
                let mut vary: Vec<String> = Vec::new();
                let mut cacheable_status_codes: Vec<u16> = vec![200];
                let mut log_not_available = true;
                let mut on_cache_not_available_expr: Option<String> = None;
                for prop in &obj.properties {
                    if matches!(prop, ObjectPropertyKind::MethodProperty(_)) {
                        let cb = extract_method_callback_expr(
                            prop,
                            "onCacheNotAvailable",
                            &wrapped,
                            false,
                        )?;
                        log_not_available = false;
                        on_cache_not_available_expr = Some(cb);
                        continue;
                    }
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    match key {
                        "cacheName" => {
                            if let Some(s) = official.resolve_const_str(&p.value) {
                                cache_name = Some(s.to_string());
                                cache_name_cb = None;
                            } else {
                                let cb = super::inliner::rewrite_mw_callback_fn(
                                    &p.value,
                                    &[],
                                    Some(official),
                                    wrapped,
                                )?;
                                cache_name = None;
                                cache_name_cb = Some(cb);
                            }
                        }
                        "keyGenerator" => {
                            if matches!(&p.value, Expression::Identifier(id) if id.name == "undefined")
                            {
                                key_generator_cb = None;
                            } else {
                                let cb = super::inliner::rewrite_mw_callback_fn(
                                    &p.value,
                                    &[],
                                    Some(official),
                                    wrapped,
                                )?;
                                key_generator_cb = Some(cb);
                            }
                        }
                        "wait" => match &p.value {
                            Expression::BooleanLiteral(b) => wait = b.value,
                            Expression::Identifier(id) if id.name == "undefined" => wait = false,
                            _ => return None,
                        },
                        "cacheControl" => {
                            if let Some(raw) = official.resolve_const_str(&p.value) {
                                if !raw.is_empty() {
                                    cache_control.clear();
                                    for d in raw.split(',') {
                                        let trimmed = d.trim();
                                        let mut it = trimmed.splitn(2, '=');
                                        let dn = it.next().unwrap_or("").to_ascii_lowercase();
                                        let dv = it
                                            .next()
                                            .filter(|v| !v.is_empty())
                                            .map(|v| v.to_ascii_lowercase());
                                        cache_control.push((dn, dv));
                                    }
                                }
                            } else if !matches!(p.value.get_inner_expression(), Expression::Identifier(id) if id.name == "undefined")
                                && !matches!(p.value.get_inner_expression(), Expression::UnaryExpression(u) if u.operator == oxc_ast::ast::UnaryOperator::Void)
                            {
                                return None;
                            }
                        }
                        "vary" => {
                            if let Some(s) = official.resolve_const_str(&p.value) {
                                vary.clear();
                                for d in s.split(',') {
                                    let norm = d.trim().to_ascii_lowercase();
                                    if norm == "*" {
                                        return None;
                                    }
                                    if !norm.is_empty() && !vary.contains(&norm) {
                                        vary.push(norm);
                                    }
                                }
                            } else if let Some(list) = official.resolve_const_str_array(&p.value) {
                                vary.clear();
                                for s in list {
                                    let norm = s.trim().to_ascii_lowercase();
                                    if norm == "*" {
                                        return None;
                                    }
                                    if !norm.is_empty() && !vary.contains(&norm) {
                                        vary.push(norm);
                                    }
                                }
                            } else if !matches!(p.value.get_inner_expression(), Expression::Identifier(id) if id.name == "undefined")
                                && !matches!(p.value.get_inner_expression(), Expression::UnaryExpression(u) if u.operator == oxc_ast::ast::UnaryOperator::Void)
                                && !matches!(p.value.get_inner_expression(), Expression::NullLiteral(_))
                            {
                                return None;
                            }
                        }
                        "cacheableStatusCodes" => match &p.value {
                            Expression::ArrayExpression(arr) => {
                                let mut codes = Vec::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    let v = official.resolve_const_u64(el.as_expression()?)?;
                                    if v > 999 {
                                        return None;
                                    }
                                    let c = v as u16;
                                    if !codes.contains(&c) {
                                        codes.push(c);
                                    }
                                }
                                cacheable_status_codes = codes;
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {}
                            _ => return None,
                        },
                        "onCacheNotAvailable" => match p.value.get_inner_expression() {
                            Expression::BooleanLiteral(b) if !b.value => {
                                log_not_available = false;
                                on_cache_not_available_expr = None;
                            }
                            _ => {
                                match extract_value_callback_expr(&p.value, &wrapped, false)? {
                                    Some(cb) => {
                                        log_not_available = false;
                                        on_cache_not_available_expr = Some(cb);
                                    }
                                    None => {
                                        log_not_available = true;
                                        on_cache_not_available_expr = None;
                                    }
                                }
                            }
                        },
                        "maxQueryBodySize" => {
                            let _ = official.resolve_const_u64(&p.value)?;
                        }
                        _ => return None,
                    }
                }
                if cache_name.is_none() && cache_name_cb.is_none() {
                    return None;
                }
                return Some(StaticHeaderMw {
                    caches: vec![CacheMw {
                        cache_name,
                        cache_name_cb,
                        key_generator_cb,
                        wait,
                        cache_control,
                        vary,
                        cacheable_status_codes,
                        log_not_available,
                        on_cache_not_available_expr,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.ssg_params.contains(name)
                || official.disable_ssg.contains(name)
                || official.only_ssg.contains(name)
            {
                return super::middleware_custom::extract_ssg_middleware(
                    name, call, official, &wrapped,
                );
            }
            if official.mount.contains(name) {
                if call.arguments.is_empty() || call.arguments.len() > 2 {
                    return None;
                }
                let handler_arg = call.arguments[0].as_expression()?;
                let span = oxc_span::GetSpan::span(handler_arg);
                let handler_expr = wrapped
                    .get(span.start as usize..span.end as usize)?
                    .to_string();
                let mut replace_request = true;
                if let Some(opt_arg) = call.arguments.get(1) {
                    let Expression::ObjectExpression(obj) = opt_arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "replaceRequest" => match &p.value {
                                Expression::BooleanLiteral(b) if !b.value => {
                                    replace_request = false;
                                }
                                Expression::Identifier(id) if id.name == "undefined" => {
                                    replace_request = true;
                                }
                                _ => return None,
                            },
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    mounts: vec![MountMw {
                        handler_expr,
                        replace_request,
                        strip_len: 0,
                    }],
                    ..Default::default()
                });
            }
            let is_jwt = official.jwt.contains(name);
            let is_jwk = official.jwk.contains(name);
            if (is_jwt || is_jwk) && call.arguments.len() == 1 {
                let Expression::ObjectExpression(obj) = call.arguments[0].as_expression()? else {
                    return None;
                };
                return super::middleware_auth::extract_jwt_or_jwk_mw(
                    obj, is_jwt, is_jwk, official, &wrapped,
                );
            }
            if official.pretty_json.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut space: u64 = 2;
                let mut query = "pretty".to_string();
                let mut force = false;
                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "space" => {
                                space = official.resolve_const_u64(&p.value)?;
                            }
                            "query" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                query = s.value.as_str()?.to_string();
                            }
                            "force" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                force = b.value;
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    pretty_jsons: vec![PrettyJsonMw {
                        space,
                        query,
                        force,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.language_detector.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut supported = vec!["en".to_string()];
                let mut fallback = "en".to_string();
                let mut order = "qch".to_string();
                let mut lookup_query = "lang".to_string();
                let mut lookup_cookie = "language".to_string();
                let mut lookup_header = "accept-language".to_string();
                let mut lookup_path_index: u32 = 0;
                let mut ignore_case = true;
                let mut caches_cookie = true;
                // Default cookieOptions from Hono v5 languageDetector + setCookie path: "/"
                let mut c_max_age: Option<u64> = Some(31_536_000);
                let mut c_domain: Option<String> = None;
                let mut c_path: Option<String> = Some("/".to_string());
                let mut c_http_only = true;
                let mut c_secure = true;
                let mut c_same_site: Option<String> = Some("Strict".to_string());
                let mut c_priority: Option<String> = None;
                let mut c_partitioned = false;
                let mut c_prefix: Option<String> = None;
                let mut convert_detected_language_expr: Option<String> = None;

                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        if matches!(prop, ObjectPropertyKind::MethodProperty(_)) {
                            convert_detected_language_expr = Some(extract_method_callback_expr(
                                prop,
                                "convertDetectedLanguage",
                                &wrapped,
                                false,
                            )?);
                            continue;
                        }
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "supportedLanguages" => {
                                supported = official.resolve_const_str_array(&p.value)?;
                            }
                            "fallbackLanguage" => {
                                fallback = official.resolve_const_str(&p.value)?.to_string();
                            }
                            "order" => {
                                let list = official.resolve_const_str_array(&p.value)?;
                                let mut ord = String::with_capacity(list.len());
                                for item in &list {
                                    let ch = match item.as_str() {
                                        "querystring" => 'q',
                                        "cookie" => 'c',
                                        "header" => 'h',
                                        "path" => 'p',
                                        _ => return None,
                                    };
                                    ord.push(ch);
                                }
                                order = ord;
                            }
                            "lookupQueryString" => {
                                lookup_query = official.resolve_const_str(&p.value)?.to_string();
                            }
                            "lookupCookie" => {
                                lookup_cookie = official.resolve_const_str(&p.value)?.to_string();
                            }
                            "lookupFromHeaderKey" => {
                                lookup_header = official.resolve_const_str(&p.value)?.to_string();
                            }
                            "convertDetectedLanguage" => {
                                convert_detected_language_expr =
                                    extract_value_callback_expr(&p.value, &wrapped, false)?;
                            }
                            "lookupFromPathIndex" => {
                                let v = official.resolve_const_u64(&p.value)?;
                                lookup_path_index = u32::try_from(v).ok()?;
                            }
                            "ignoreCase" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                ignore_case = b.value;
                            }
                            "debug" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                if b.value {
                                    return None;
                                }
                            }
                            "caches" => match &p.value {
                                Expression::BooleanLiteral(b) if !b.value => {
                                    caches_cookie = false;
                                }
                                Expression::ArrayExpression(arr) => {
                                    let mut has_cookie = false;
                                    for el in &arr.elements {
                                        let Expression::StringLiteral(s) = el.as_expression()? else {
                                            return None;
                                        };
                                        if s.value.as_str()? == "cookie" {
                                            has_cookie = true;
                                        } else {
                                            return None;
                                        }
                                    }
                                    caches_cookie = has_cookie;
                                }
                                _ => return None,
                            },
                            "cookieOptions" => {
                                let Expression::ObjectExpression(cobj) = &p.value else {
                                    return None;
                                };
                                for cprop in &cobj.properties {
                                    let ObjectPropertyKind::ObjectProperty(cp) = cprop else {
                                        return None;
                                    };
                                    let ckey = match &cp.key {
                                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                        _ => return None,
                                    };
                                    match ckey {
                                        "maxAge" => {
                                            c_max_age = Some(official.resolve_const_u64(&cp.value)?);
                                        }
                                        "domain" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            c_domain = Some(s.value.as_str()?.to_string());
                                        }
                                        "path" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            c_path = Some(s.value.as_str()?.to_string());
                                        }
                                        "httpOnly" => {
                                            let Expression::BooleanLiteral(b) = &cp.value else {
                                                return None;
                                            };
                                            c_http_only = b.value;
                                        }
                                        "secure" => {
                                            let Expression::BooleanLiteral(b) = &cp.value else {
                                                return None;
                                            };
                                            c_secure = b.value;
                                        }
                                        "sameSite" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            let sv = s.value.as_str()?;
                                            let cap = match sv.to_ascii_lowercase().as_str() {
                                                "strict" => "Strict",
                                                "lax" => "Lax",
                                                "none" => "None",
                                                _ => return None,
                                            };
                                            c_same_site = Some(cap.to_string());
                                        }
                                        "priority" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            let pv = s.value.as_str()?;
                                            let cap = match pv.to_ascii_lowercase().as_str() {
                                                "low" => "Low",
                                                "medium" => "Medium",
                                                "high" => "High",
                                                _ => return None,
                                            };
                                            c_priority = Some(cap.to_string());
                                        }
                                        "partitioned" => {
                                            let Expression::BooleanLiteral(b) = &cp.value else {
                                                return None;
                                            };
                                            c_partitioned = b.value;
                                        }
                                        "prefix" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            let pf = s.value.as_str()?;
                                            if !matches!(pf, "secure" | "host") {
                                                return None;
                                            }
                                            c_prefix = Some(pf.to_string());
                                        }
                                        _ => return None,
                                    }
                                }
                            }
                            _ => return None,
                        }
                    }
                }
                // Hono validateOptions: fallback must be included in supportedLanguages
                if !supported.contains(&fallback) {
                    return None;
                }
                let cache_cookie = if caches_cookie {
                    let final_name = match c_prefix.as_deref() {
                        Some("secure") => {
                            c_secure = true;
                            format!("__Secure-{lookup_cookie}")
                        }
                        Some("host") => {
                            c_secure = true;
                            c_path = Some("/".to_string());
                            c_domain = None;
                            format!("__Host-{lookup_cookie}")
                        }
                        _ => lookup_cookie.clone(),
                    };
                    if final_name.is_empty()
                        || !final_name.bytes().all(|b| {
                            b > 0x20
                                && b < 0x7f
                                && !b"()<>@,;:\\\"/[]?={}".contains(&b)
                        })
                    {
                        return None;
                    }
                    let low_name = final_name.to_ascii_lowercase();
                    if low_name.starts_with("__secure-") && !c_secure {
                        return None;
                    }
                    if low_name.starts_with("__host-")
                        && (!c_secure || c_path.as_deref() != Some("/") || c_domain.is_some())
                    {
                        return None;
                    }
                    if c_partitioned && !c_secure {
                        return None;
                    }
                    if let Some(ma) = c_max_age {
                        if ma > 34_560_000 {
                            return None;
                        }
                    }
                    for opt_s in [c_domain.as_deref(), c_path.as_deref()] {
                        if let Some(s) = opt_s {
                            if s.contains(';') || s.contains('\r') || s.contains('\n') {
                                return None;
                            }
                        }
                    }
                    let mut suffix = String::new();
                    if let Some(ma) = c_max_age {
                        suffix.push_str(&format!("; Max-Age={ma}"));
                    }
                    if let Some(dom) = &c_domain {
                        if !dom.is_empty() {
                            suffix.push_str(&format!("; Domain={dom}"));
                        }
                    }
                    if let Some(pth) = &c_path {
                        if !pth.is_empty() {
                            suffix.push_str(&format!("; Path={pth}"));
                        }
                    }
                    if c_http_only {
                        suffix.push_str("; HttpOnly");
                    }
                    if c_secure {
                        suffix.push_str("; Secure");
                    }
                    if let Some(ss) = &c_same_site {
                        suffix.push_str(&format!("; SameSite={ss}"));
                    }
                    if let Some(pr) = &c_priority {
                        suffix.push_str(&format!("; Priority={pr}"));
                    }
                    if c_partitioned {
                        suffix.push_str("; Partitioned");
                    }
                    let needs_encode = supported.iter().any(|s| {
                        !s.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
                        })
                    });
                    Some((format!("{final_name}="), suffix, needs_encode))
                } else {
                    None
                };
                return Some(StaticHeaderMw {
                    language_detectors: vec![LanguageDetectorMw {
                        supported,
                        fallback,
                        order,
                        lookup_query,
                        lookup_cookie,
                        lookup_header,
                        lookup_path_index,
                        ignore_case,
                        cache_cookie,
                        convert_detected_language_expr,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
            if official.method_not_allowed.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let Expression::ObjectExpression(obj) = call.arguments[0].as_expression()? else {
                    return None;
                };
                let mut seen_app = false;
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    match key {
                        "app" => {
                            let Expression::Identifier(id) = &p.value else {
                                return None;
                            };
                            if id.name.as_str() != official.app_name {
                                return None;
                            }
                            seen_app = true;
                        }
                        _ => return None,
                    }
                }
                if !seen_app {
                    return None;
                }
                return Some(StaticHeaderMw {
                    has_method_not_allowed: true,
                    ..Default::default()
                });
            }
            if official.ip_restriction.contains(name) {
                if call.arguments.len() < 2 || call.arguments.len() > 3 {
                    return None;
                }
                let get_ip_arg = call.arguments[0].as_expression()?;
                let (ip_c_name, ip_ret_expr) = match get_ip_arg {
                    Expression::ArrowFunctionExpression(arrow) => {
                        if arrow.r#async || arrow.params.items.len() != 1 {
                            return None;
                        }
                        let BindingPattern::BindingIdentifier(id) = &arrow.params.items[0].pattern
                        else {
                            return None;
                        };
                        let expr = match &arrow.body {
                            ArrowFunctionBody::FunctionBody(body) => {
                                if body.statements.len() != 1 {
                                    return None;
                                }
                                match &body.statements[0] {
                                    Statement::ExpressionStatement(es) => &es.expression,
                                    Statement::ReturnStatement(rs) => rs.argument.as_ref()?,
                                    _ => return None,
                                }
                            }
                            other => other.as_expression()?,
                        };
                        (id.name.as_str(), expr)
                    }
                    Expression::FunctionExpression(fn_ex) => {
                        if fn_ex.r#async || fn_ex.params.items.len() != 1 {
                            return None;
                        }
                        let BindingPattern::BindingIdentifier(id) = &fn_ex.params.items[0].pattern
                        else {
                            return None;
                        };
                        let body = fn_ex.body.as_ref()?;
                        if body.statements.len() != 1 {
                            return None;
                        }
                        let Statement::ReturnStatement(rs) = &body.statements[0] else {
                            return None;
                        };
                        (id.name.as_str(), rs.argument.as_ref()?)
                    }
                    _ => return None,
                };
                let (get_ip_expr, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    ip_ret_expr,
                    ip_c_name,
                    &[],
                    false,
                    Some(official),
                    &wrapped,
                )?;
                if used_call || used_await {
                    return None;
                }
                let Expression::ObjectExpression(obj) = call.arguments[1].as_expression()? else {
                    return None;
                };
                let mut deny_rules = Vec::new();
                let mut allow_rules = Vec::new();
                let mut has_allow_list = false;
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    match key {
                        "denyList" => {
                            let list = official.resolve_const_str_array(&p.value)?;
                            for s in list {
                                deny_rules.push(parse_ip4_rule(&s)?);
                            }
                        }
                        "allowList" => {
                            let list = official.resolve_const_str_array(&p.value)?;
                            for s in list {
                                allow_rules.push(parse_ip4_rule(&s)?);
                            }
                            has_allow_list = !allow_rules.is_empty();
                        }
                        _ => return None,
                    }
                }
                let on_error = if call.arguments.len() == 3 {
                    let arg2 = call.arguments[2].as_expression()?;
                    let inner = arg2.get_inner_expression();
                    if matches!(inner, Expression::Identifier(id) if id.name.as_str() == "undefined")
                    {
                        None
                    } else {
                        let (res, has_user_call, is_throw) =
                            super::inliner_types::parse_mw_error_response_fn_with_first_arg(
                                arg2,
                                Some("__PYRIS_IP_REMOTE__"),
                                true,
                                Some(official),
                                wrapped,
                            )?;
                        Some(BodyLimitOnError {
                            res,
                            has_user_call,
                            is_throw,
                        })
                    }
                } else {
                    None
                };
                return Some(StaticHeaderMw {
                    ip_restrictions: vec![IpRestrictionGuard {
                        get_ip_expr,
                        deny_rules,
                        allow_rules,
                        has_allow_list,
                        on_error,
                    }],
                    ..Default::default()
                });
            }
            if official.combine_some.contains(name) {
                if call.arguments.is_empty() {
                    return None;
                }
                let mut branches = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    let arg_expr = arg.as_expression()?;
                    branches.push(super::middleware_combine::extract_some_branch(
                        arg_expr, &wrapped, official,
                    )?);
                }
                return Some(StaticHeaderMw {
                    some_guards: vec![branches],
                    ..Default::default()
                });
            }
            if official.combine_except.contains(name) {
                return super::middleware_combine::extract_except_guard_mw(
                    call, &wrapped, official,
                );
            }
            if official.method_override.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression()
                else {
                    return None;
                };
                let mut has_app = false;
                let mut header: Option<String> = None;
                let mut query: Option<String> = None;
                let mut form: Option<String> = None;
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
                    match key {
                        "app" => {
                            let Expression::Identifier(id) = &p.value else {
                                return None;
                            };
                            if id.name.as_str() != official.app_name {
                                return None;
                            }
                            has_app = true;
                        }
                        "header" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            header = Some(s.value.as_str()?.to_string());
                        }
                        "query" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            query = Some(s.value.as_str()?.to_string());
                        }
                        "form" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            form = Some(s.value.as_str()?.to_string());
                        }
                        _ => return None,
                    }
                }
                if !has_app {
                    return None;
                }
                let mode = if let Some(header_name) = header {
                    MethodOverrideMode::Header { header_name }
                } else if let Some(query_name) = query {
                    MethodOverrideMode::Query { query_name }
                } else {
                    MethodOverrideMode::Form {
                        field_name: form.unwrap_or_else(|| "_method".to_string()),
                    }
                };
                return Some(StaticHeaderMw {
                    method_overrides: vec![MethodOverrideMw {
                        mode,
                        skip_cond: None,
                    }],
                    ..Default::default()
                });
            }
        }
        return None;
}
