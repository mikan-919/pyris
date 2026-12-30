//! Compile-time AOT fusion for official and custom header, auth, and CORS middlewares.

use std::collections::BTreeMap;

pub(super) use super::middleware_combine::normalize_combine_middlewares;
use super::middleware_custom::{
    PreCondHeaders, parse_custom_post_stmt, parse_custom_pre_if_stmt, parse_hono_validator_fn,
    rewrite_mutable_local_mutation,
};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

pub(super) use super::middleware_types::*;

pub(super) use super::middleware_bindings::{
    OfficialMwBindings, collect_official_mw_bindings, encode_base64,
    is_prunable_official_mw_import, parse_static_csp_object,
};

/// Detect pure static-header middlewares:
/// 1. Official `poweredBy()` / `poweredBy({ serverName: "..." })` from `hono/powered-by`
/// 2. Official `secureHeaders()` (default options) from `hono/secure-headers`
/// 3. Inline `async (c, next) => { [c.header("k", "v");]* await next(); [c.header("k", "v");]* }`
/// so they can be fused into pre-allocated ResponseInit objects at compile time.
pub(super) fn extract_static_header_middleware(
    js_code: &str,
    official: &OfficialMwBindings,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, ObjectPropertyKind, PropertyKey, Statement,
    };

    let wrapped = format!("({js_code});");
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

    // Official middleware factory calls: poweredBy(...) / secureHeaders()
    if let Expression::CallExpression(call) = expr {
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
                                if let Expression::StringLiteral(s) = &p.value {
                                    server_name = s.value.as_str().map(|v| v.to_string());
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
                let mut csp: Option<String> = None;
                let mut csp_ro: Option<String> = None;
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
                                    if let Some(val) = parse_static_csp_object(csp_obj) {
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
                                    if let Some(val) = parse_static_csp_object(csp_obj) {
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
                    if let Some(v) = csp {
                        post.push(("content-security-policy".to_string(), v));
                    }
                    if let Some(v) = csp_ro {
                        post.push(("content-security-policy-report-only".to_string(), v));
                    }
                    return Some(StaticHeaderMw {
                        post,
                        post_delete: if remove_powered_by {
                            vec!["x-powered-by".into()]
                        } else {
                            Vec::new()
                        },
                        ..Default::default()
                    });
                }
                return None;
            }
            // Round 25: Full official `cors(options?)` from `hono/cors` AOT fusion (non-OPTIONS + OPTIONS preflight)
            if official.cors.contains(name) && call.arguments.len() <= 1 {
                let mut origin = CorsOrigin::Any;
                let mut allow_methods = "GET,HEAD,PUT,POST,DELETE,PATCH,QUERY".to_string();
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
                            allow_headers,
                            expose_headers,
                            credentials,
                            max_age,
                            skip_cond: None,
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
                            // `generator` or unknown options fall back to runtime requestId()
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    request_ids: vec![RequestIdMw {
                        limit_length,
                        header_name,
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
                if let Some(arg0) = call.arguments.first() {
                    let Some(Expression::ObjectExpression(obj)) = arg0.as_expression() else {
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
                            "alwaysRedirect" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                always_redirect = b.value;
                            }
                            // `skip` or unknown options fall back to Hono runtime
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    trailing_slashes: vec![TrailingSlashMw {
                        kind,
                        always_redirect,
                        skip_cond: None,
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
                        // custom `onError` or unknown options fall back to Hono runtime
                        _ => return None,
                    }
                }
                let max_size = max_size?;
                return Some(StaticHeaderMw {
                    body_limits: vec![BodyLimitGuard { max_size }],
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
                if call.arguments.len() != 1 {
                    return None;
                }
                let arg_expr = call.arguments[0].as_expression()?;
                let duration_ms = official.resolve_const_u64(arg_expr)?;
                if duration_ms == 0 {
                    return None;
                }
                return Some(StaticHeaderMw {
                    timeouts: vec![TimeoutMw {
                        duration_ms,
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
                let mut cross_origin: Option<String> = None;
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
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                total_description = s.value.as_str()?.to_string();
                            }
                            "autoEnd" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                auto_end = b.value;
                            }
                            "enabled" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                enabled = b.value;
                            }
                            "crossOrigin" => match &p.value {
                                Expression::BooleanLiteral(b) => {
                                    cross_origin = if b.value { Some("*".to_string()) } else { None };
                                }
                                Expression::StringLiteral(s) => {
                                    let sv = s.value.as_str()?;
                                    cross_origin = if sv.is_empty() { None } else { Some(sv.to_string()) };
                                }
                                _ => return None,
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
                        cross_origin,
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
                            "weak" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                weak = b.value;
                            }
                            "retainedHeaders" => {
                                let Expression::ArrayExpression(arr) = &p.value else {
                                    return None;
                                };
                                let mut list = Vec::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    let Expression::StringLiteral(s) = el.as_expression()? else {
                                        return None;
                                    };
                                    list.push(s.value.as_str()?.to_ascii_lowercase());
                                }
                                retained_headers = Some(list);
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    etags: vec![EtagMw {
                        weak,
                        retained_headers,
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
                let mut wait = false;
                let mut cache_control: Vec<(String, Option<String>)> = Vec::new();
                let mut vary: Vec<String> = Vec::new();
                let mut cacheable_status_codes: Vec<u16> = vec![200];
                let mut log_not_available = true;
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
                        "cacheName" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            cache_name = Some(s.value.as_str()?.to_string());
                        }
                        "wait" => match &p.value {
                            Expression::BooleanLiteral(b) => wait = b.value,
                            Expression::Identifier(id) if id.name == "undefined" => wait = false,
                            _ => return None,
                        },
                        "cacheControl" => match &p.value {
                            Expression::StringLiteral(s) => {
                                let raw = s.value.as_str()?;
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
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {}
                            _ => return None,
                        },
                        "vary" => match &p.value {
                            Expression::StringLiteral(s) => {
                                vary.clear();
                                for d in s.value.as_str()?.split(',') {
                                    let norm = d.trim().to_ascii_lowercase();
                                    if norm == "*" {
                                        return None;
                                    }
                                    if !norm.is_empty() && !vary.contains(&norm) {
                                        vary.push(norm);
                                    }
                                }
                            }
                            Expression::ArrayExpression(arr) => {
                                vary.clear();
                                for el in &arr.elements {
                                    let Expression::StringLiteral(s) = el.as_expression()? else {
                                        return None;
                                    };
                                    let norm = s.value.as_str()?.trim().to_ascii_lowercase();
                                    if norm == "*" {
                                        return None;
                                    }
                                    if !norm.is_empty() && !vary.contains(&norm) {
                                        vary.push(norm);
                                    }
                                }
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {}
                            Expression::NullLiteral(_) => {}
                            _ => return None,
                        },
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
                        "onCacheNotAvailable" => match &p.value {
                            Expression::BooleanLiteral(b) if !b.value => {
                                log_not_available = false;
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {
                                log_not_available = true;
                            }
                            _ => return None,
                        },
                        "maxQueryBodySize" => {
                            let _ = official.resolve_const_u64(&p.value)?;
                        }
                        _ => return None,
                    }
                }
                let cache_name = cache_name?;
                return Some(StaticHeaderMw {
                    caches: vec![CacheMw {
                        cache_name,
                        wait,
                        cache_control,
                        vary,
                        cacheable_status_codes,
                        log_not_available,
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
                            "supportedLanguages" => {
                                let Expression::ArrayExpression(arr) = &p.value else {
                                    return None;
                                };
                                let mut list = Vec::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    let Expression::StringLiteral(s) = el.as_expression()? else {
                                        return None;
                                    };
                                    list.push(s.value.as_str()?.to_string());
                                }
                                supported = list;
                            }
                            "fallbackLanguage" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                fallback = s.value.as_str()?.to_string();
                            }
                            "order" => {
                                let Expression::ArrayExpression(arr) = &p.value else {
                                    return None;
                                };
                                let mut ord = String::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    let Expression::StringLiteral(s) = el.as_expression()? else {
                                        return None;
                                    };
                                    let ch = match s.value.as_str()? {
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
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                lookup_query = s.value.as_str()?.to_string();
                            }
                            "lookupCookie" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                lookup_cookie = s.value.as_str()?.to_string();
                            }
                            "lookupFromHeaderKey" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                lookup_header = s.value.as_str()?.to_string();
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
                if call.arguments.len() != 2 {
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
                return Some(StaticHeaderMw {
                    ip_restrictions: vec![IpRestrictionGuard {
                        get_ip_expr,
                        deny_rules,
                        allow_rules,
                        has_allow_list,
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

    let (is_async_fn, c_name, next_name, body) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.params.items.len() != 2 {
                return None;
            }
            let ArrowFunctionBody::FunctionBody(body) = &arrow.body else {
                return None;
            };
            let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
                return None;
            };
            let BindingPattern::BindingIdentifier(next_id) = &arrow.params.items[1].pattern else {
                return None;
            };
            (arrow.r#async, c_id.name.as_str(), next_id.name.as_str(), &**body)
        }
        Expression::FunctionExpression(func) => {
            if func.r#generator || func.params.items.len() != 2 {
                return None;
            }
            let body = func.body.as_deref()?;
            let BindingPattern::BindingIdentifier(c_id) = &func.params.items[0].pattern else {
                return None;
            };
            let BindingPattern::BindingIdentifier(next_id) = &func.params.items[1].pattern else {
                return None;
            };
            (func.r#async, c_id.name.as_str(), next_id.name.as_str(), body)
        }
        _ => return None,
    };

    let mut pre = Vec::new();
    let mut pre_dyn: Vec<(String, String)> = Vec::new();
    let mut post = Vec::new();
    let mut custom_steps = Vec::new();
    let mut custom_steps_has_user_call = false;
    let mut custom_steps_is_async = false;
    let mut custom_steps_first_async_idx: Option<usize> = None;
    let mut custom_post_steps: Vec<CustomPostStep> = Vec::new();
    let mut custom_post_has_user_call = false;
    let mut custom_post_is_async = false;
    let mut post_local_counter: usize = 0;
    let mut local_renames: Vec<(String, String)> = Vec::new();
    let mut mutable_locals: Vec<String> = Vec::new();
    let mut seen_next = false;

    for s in &body.statements {
        if seen_next {
            // Fast path: keep pure 2-arg literal `c.header("K", "V")` in `post` until a dynamic
            // or non-header post-`next()` statement appears, then flush earlier `post` entries
            // into `custom_post_steps` so sequential order is preserved 100%.
            if custom_post_steps.is_empty() {
                if let Statement::ExpressionStatement(es) = s {
                    if let Expression::CallExpression(call) = &es.expression {
                        if let Expression::StaticMemberExpression(mem) = &call.callee {
                            if let Expression::Identifier(obj) = &mem.object {
                                if obj.name.as_str() == c_name
                                    && mem.property.name.as_str() == "header"
                                    && call.arguments.len() == 2
                                {
                                    if let (
                                        Some(Expression::StringLiteral(k)),
                                        Some(Expression::StringLiteral(v)),
                                    ) = (
                                        call.arguments[0].as_expression(),
                                        call.arguments[1].as_expression(),
                                    ) {
                                        post.push((
                                            k.value.as_str()?.to_string(),
                                            v.value.as_str()?.to_string(),
                                        ));
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                for (pk, pv) in post.drain(..) {
                    custom_post_steps.push(CustomPostStep::SetHeader {
                        key_expr: format!("{pk:?}"),
                        val_expr: format!("{pv:?}"),
                        append: false,
                    });
                }
            }
            parse_custom_post_stmt(
                s,
                false,
                c_name,
                next_name,
                is_async_fn,
                official,
                &wrapped,
                &mut local_renames,
                &mut mutable_locals,
                &mut post_local_counter,
                &mut custom_post_steps,
                &mut custom_post_has_user_call,
                &mut custom_post_is_async,
            )?;
            continue;
        }
        match s {
            // Round 24, 26, Cycle 41 & Cycle 49: Middleware-local `const`/`let <ident | pattern> [= <safe_expr>];` before `await next()`
            Statement::VariableDeclaration(vd) if !seen_next => {
                use oxc_ast::ast::VariableDeclarationKind;
                if !matches!(
                    vd.kind,
                    VariableDeclarationKind::Const | VariableDeclarationKind::Let
                ) || vd.declarations.len() != 1
                {
                    return None;
                }
                let decl = &vd.declarations[0];
                if let BindingPattern::BindingIdentifier(id) = &decl.id {
                    let orig = id.name.as_str();
                    if orig == c_name
                        || orig == next_name
                        || local_renames.iter().any(|(k, _)| k == orig)
                    {
                        return None;
                    }
                    let renamed = format!("__PYRIS_MW_{orig}");
                    if vd.kind == VariableDeclarationKind::Const {
                        let init_expr = decl.init.as_ref()?;
                        let (rewritten, used_call, used_await) =
                            super::inliner::rewrite_safe_ctx_expr(
                                init_expr,
                                c_name,
                                &local_renames,
                                is_async_fn,
                                Some(official),
                                &wrapped,
                            )?;
                        if (used_await || (is_async_fn && used_call))
                            && custom_steps_first_async_idx.is_none()
                        {
                            custom_steps_first_async_idx = Some(custom_steps.len());
                        }
                        custom_steps_has_user_call |= used_call;
                        custom_steps_is_async |= used_await;
                        local_renames.push((orig.to_string(), renamed.clone()));
                        custom_steps.push(CustomMwStep::LocalConst {
                            ident: renamed,
                            expr: rewritten,
                        });
                    } else {
                        let stmt_js = if let Some(init_expr) = decl.init.as_ref() {
                            let (rewritten, used_call, used_await) =
                                super::inliner::rewrite_safe_ctx_expr(
                                    init_expr,
                                    c_name,
                                    &local_renames,
                                    is_async_fn,
                                    Some(official),
                                    &wrapped,
                                )?;
                            if (used_await || (is_async_fn && used_call))
                                && custom_steps_first_async_idx.is_none()
                            {
                                custom_steps_first_async_idx = Some(custom_steps.len());
                            }
                            custom_steps_has_user_call |= used_call;
                            custom_steps_is_async |= used_await;
                            format!("let {renamed} = {rewritten};")
                        } else {
                            format!("let {renamed};")
                        };
                        mutable_locals.push(orig.to_string());
                        local_renames.push((orig.to_string(), renamed));
                        custom_steps.push(CustomMwStep::Stmt(stmt_js));
                    }
                } else {
                    let init_expr = decl.init.as_ref()?;
                    let (rewritten, mut used_call, mut used_await) =
                        if let Some(c_var_obj) = super::inliner_ctx::try_rewrite_c_var_object_destruct_init(
                            &decl.id,
                            init_expr,
                            c_name,
                            &[],
                            true,
                        ) {
                            (c_var_obj, false, false)
                        } else {
                            super::inliner::rewrite_safe_ctx_expr(
                                init_expr,
                                c_name,
                                &local_renames,
                                is_async_fn,
                                Some(official),
                                &wrapped,
                            )?
                        };
                    let (pattern_js, new_bindings) =
                        super::middleware_patterns::rewrite_custom_binding_pattern(
                            &decl.id,
                            false,
                            "",
                            true,
                            c_name,
                            next_name,
                            is_async_fn,
                            official,
                            &wrapped,
                            &local_renames,
                            None,
                            &mut used_call,
                            &mut used_await,
                        )?;
                    if (used_await || (is_async_fn && used_call))
                        && custom_steps_first_async_idx.is_none()
                    {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= used_call;
                    custom_steps_is_async |= used_await;
                    let mut idents = Vec::with_capacity(new_bindings.len());
                    for (orig, renamed) in new_bindings {
                        if vd.kind == VariableDeclarationKind::Let {
                            mutable_locals.push(orig.clone());
                        }
                        local_renames.push((orig, renamed.clone()));
                        idents.push(renamed);
                    }
                    custom_steps.push(CustomMwStep::DestructDecl {
                        is_const: vd.kind == VariableDeclarationKind::Const,
                        pattern_js,
                        expr: rewritten,
                        idents,
                    });
                }
            }
            // Round 24, 26 & Cycle 39: Middleware early-return/throw guard or conditional pre-`next()` if/else block
            Statement::IfStatement(ifs) if !seen_next => {
                let mut if_call = false;
                let mut if_await = false;
                let mut pre_cond = PreCondHeaders::new(&mut pre, &mut pre_dyn);
                let step = parse_custom_pre_if_stmt(
                    ifs,
                    false,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    &wrapped,
                    &mut pre_cond,
                    &local_renames,
                    &mutable_locals,
                    &mut post_local_counter,
                    &mut if_call,
                    &mut if_await,
                )?;
                if (if_await || (is_async_fn && if_call))
                    && custom_steps_first_async_idx.is_none()
                {
                    custom_steps_first_async_idx = Some(custom_steps.len());
                }
                custom_steps_has_user_call |= if_call;
                custom_steps_is_async |= if_await;
                for decl in pre_cond.decls {
                    custom_steps.push(CustomMwStep::Stmt(decl));
                }
                custom_steps.push(step);
            }
            // Cycle 42 & 43: `try { await next(); ... } ...` OR pre-`next()` `try { ... } [catch] [finally]`
            Statement::TryStatement(ts) if !seen_next => {
                if ts
                    .block
                    .body
                    .first()
                    .is_some_and(|first| super::middleware_custom::is_await_next_stmt(first, next_name))
                {
                    seen_next = true;
                    super::middleware_custom::parse_custom_post_try_stmt(
                        ts,
                        true,
                        false,
                        c_name,
                        next_name,
                        is_async_fn,
                        official,
                        &wrapped,
                        &local_renames,
                        &mutable_locals,
                        &mut post_local_counter,
                        &mut custom_post_steps,
                        &mut custom_post_has_user_call,
                        &mut custom_post_is_async,
                    )?;
                } else {
                    let mut try_call = false;
                    let mut try_await = false;
                    let mut pre_cond = PreCondHeaders::new(&mut pre, &mut pre_dyn);
                    let step = super::middleware_custom::parse_custom_pre_try_stmt(
                        ts,
                        false,
                        c_name,
                        next_name,
                        is_async_fn,
                        official,
                        &wrapped,
                        &mut pre_cond,
                        &local_renames,
                        &mutable_locals,
                        &mut post_local_counter,
                        &mut try_call,
                        &mut try_await,
                    )?;
                    if (try_await || (is_async_fn && try_call))
                        && custom_steps_first_async_idx.is_none()
                    {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= try_call;
                    custom_steps_is_async |= try_await;
                    for decl in pre_cond.decls {
                        custom_steps.push(CustomMwStep::Stmt(decl));
                    }
                    custom_steps.push(step);
                }
            }
            Statement::SwitchStatement(sw) if !seen_next => {
                let mut sw_call = false;
                let mut sw_await = false;
                let mut pre_cond = PreCondHeaders::new(&mut pre, &mut pre_dyn);
                let step = super::middleware_custom::parse_custom_pre_switch_stmt(
                    sw,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    &wrapped,
                    &mut pre_cond,
                    &local_renames,
                    &mutable_locals,
                    &mut post_local_counter,
                    &mut sw_call,
                    &mut sw_await,
                )?;
                if (sw_await || (is_async_fn && sw_call)) && custom_steps_first_async_idx.is_none() {
                    custom_steps_first_async_idx = Some(custom_steps.len());
                }
                custom_steps_has_user_call |= sw_call;
                custom_steps_is_async |= sw_await;
                for decl in pre_cond.decls {
                    custom_steps.push(CustomMwStep::Stmt(decl));
                }
                custom_steps.push(step);
            }
            Statement::ForStatement(_)
            | Statement::ForOfStatement(_)
            | Statement::ForInStatement(_)
            | Statement::WhileStatement(_)
            | Statement::DoWhileStatement(_)
                if !seen_next =>
            {
                let mut lp_call = false;
                let mut lp_await = false;
                let mut pre_cond = PreCondHeaders::new(&mut pre, &mut pre_dyn);
                let step = super::middleware_custom::parse_custom_pre_loop_stmt(
                    s,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    &wrapped,
                    &mut pre_cond,
                    &local_renames,
                    &mutable_locals,
                    &mut post_local_counter,
                    &mut lp_call,
                    &mut lp_await,
                )?;
                if (lp_await || (is_async_fn && lp_call))
                    && custom_steps_first_async_idx.is_none()
                {
                    custom_steps_first_async_idx = Some(custom_steps.len());
                }
                custom_steps_has_user_call |= lp_call;
                custom_steps_is_async |= lp_await;
                for decl in pre_cond.decls {
                    custom_steps.push(CustomMwStep::Stmt(decl));
                }
                custom_steps.push(step);
            }
            Statement::ExpressionStatement(es) => match &es.expression {
                Expression::AwaitExpression(aw) => {
                    if let Expression::CallExpression(call) = &aw.argument {
                        if let Expression::Identifier(id) = &call.callee {
                            if id.name.as_str() == next_name && call.arguments.is_empty() {
                                if seen_next {
                                    return None;
                                }
                                seen_next = true;
                                continue;
                            }
                        }
                    }
                    // Round 26: Standalone `await <safe_expr>;` before `await next()`
                    if seen_next || !is_async_fn {
                        return None;
                    }
                    if let Expression::CallExpression(call) = &aw.argument {
                        if let Some(parsed) =
                            super::inliner_cookie::parse_signed_cookie_mutation_call(
                                call, c_name, official,
                            )
                        {
                            let super::inliner_cookie::ParsedSignedCookieCall {
                                final_name,
                                val_expr,
                                sec_expr,
                                attrs_suffix,
                            } = parsed.ok()?;
                            let (v_js, v_call, _) = super::inliner::rewrite_safe_ctx_expr(
                                val_expr,
                                c_name,
                                &local_renames,
                                true,
                                Some(official),
                                &wrapped,
                            )?;
                            let (s_js, s_call, _) = super::inliner::rewrite_safe_ctx_expr(
                                sec_expr,
                                c_name,
                                &local_renames,
                                true,
                                Some(official),
                                &wrapped,
                            )?;
                            if custom_steps_first_async_idx.is_none() {
                                custom_steps_first_async_idx = Some(custom_steps.len());
                            }
                            custom_steps_has_user_call |= v_call | s_call;
                            custom_steps_is_async = true;
                            let ident = format!("__pyris_sc___PYRIS_MW_{post_local_counter}");
                            post_local_counter += 1;
                            custom_steps.push(CustomMwStep::LocalConst {
                                ident: ident.clone(),
                                expr: format!(
                                    "await __pyris_sign_cookie({final_name:?}, {v_js}, {s_js}, {attrs_suffix:?})"
                                ),
                            });
                            pre_dyn.push(("set-cookie".to_string(), ident));
                            continue;
                        }
                    }
                    let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                        &es.expression,
                        c_name,
                        &local_renames,
                        true,
                        Some(official),
                        &wrapped,
                    )?;
                    if (used_await || used_call) && custom_steps_first_async_idx.is_none() {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= used_call;
                    custom_steps_is_async |= used_await;
                    custom_steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
                }
                Expression::CallExpression(call) => {
                    if !seen_next {
                        if let Some(parsed) = super::inliner_cookie::parse_cookie_mutation_call(
                            call, c_name, official,
                        ) {
                            let val_js = match parsed.ok()? {
                                super::inliner_cookie::ParsedCookieCall::Static(cookie) => {
                                    format!("{cookie:?}")
                                }
                                super::inliner_cookie::ParsedCookieCall::Dynamic {
                                    final_name,
                                    val_expr,
                                    attrs_suffix,
                                } => {
                                    let (rewritten, used_call, used_await) =
                                        super::inliner::rewrite_safe_ctx_expr(
                                            val_expr,
                                            c_name,
                                            &local_renames,
                                            is_async_fn,
                                            Some(official),
                                            &wrapped,
                                        )?;
                                    if (used_await || (is_async_fn && used_call))
                                        && custom_steps_first_async_idx.is_none()
                                    {
                                        custom_steps_first_async_idx = Some(custom_steps.len());
                                    }
                                    custom_steps_has_user_call |= used_call;
                                    custom_steps_is_async |= used_await;
                                    format!(
                                        "{final_name:?} + \"=\" + encodeURIComponent({rewritten}) + {attrs_suffix:?}"
                                    )
                                }
                            };
                            pre_dyn.push(("set-cookie".to_string(), val_js));
                            continue;
                        }
                    }
                    let Expression::StaticMemberExpression(mem) = &call.callee else {
                        return None;
                    };
                    let Expression::Identifier(obj) = &mem.object else {
                        return None;
                    };
                    if obj.name.as_str() != c_name || call.arguments.len() != 2 {
                        return None;
                    }
                    match mem.property.name.as_str() {
                        "header" => {
                            let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            else {
                                return None;
                            };
                            let key_str = k.value.as_str()?.to_string();
                            let low_key = key_str.to_ascii_lowercase();
                            if let Some(Expression::StringLiteral(v)) =
                                call.arguments[1].as_expression()
                            {
                                let val_str = v.value.as_str()?.to_string();
                                if seen_next {
                                    post.push((key_str, val_str));
                                } else {
                                    if low_key != "set-cookie" {
                                        pre_dyn.retain(|(dk, _)| dk != &low_key);
                                    }
                                    pre.push((key_str, val_str));
                                }
                            } else if !seen_next {
                                let val_expr = call.arguments[1].as_expression()?;
                                let (rewritten, used_call, used_await) =
                                    super::inliner::rewrite_safe_ctx_expr(
                                        val_expr,
                                        c_name,
                                        &local_renames,
                                        is_async_fn,
                                        Some(official),
                                        &wrapped,
                                    )?;
                                if (used_await || (is_async_fn && used_call))
                                    && custom_steps_first_async_idx.is_none()
                                {
                                    custom_steps_first_async_idx = Some(custom_steps.len());
                                }
                                custom_steps_has_user_call |= used_call;
                                custom_steps_is_async |= used_await;
                                if low_key != "set-cookie" {
                                    pre.retain(|(pk, _)| !pk.eq_ignore_ascii_case(&low_key));
                                    pre_dyn.retain(|(dk, _)| dk != &low_key);
                                }
                                pre_dyn.push((low_key, rewritten));
                            } else {
                                return None;
                            }
                        }
                        // Round 23 & 26: Zero-Context `c.set("key", <safe_expr>)` before `await next()`
                        "set" if !seen_next => {
                            let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            else {
                                return None;
                            };
                            let key = k.value.as_str()?;
                            if key.is_empty() {
                                return None;
                            }
                            let val_expr = call.arguments[1].as_expression()?;
                            let (rewritten, used_call, used_await) =
                                super::inliner::rewrite_safe_ctx_expr(
                                    val_expr,
                                    c_name,
                                    &local_renames,
                                    is_async_fn,
                                    Some(official),
                                    &wrapped,
                                )?;
                            if (used_await || (is_async_fn && used_call))
                                && custom_steps_first_async_idx.is_none()
                            {
                                custom_steps_first_async_idx = Some(custom_steps.len());
                            }
                            custom_steps_has_user_call |= used_call;
                            custom_steps_is_async |= used_await;
                            custom_steps.push(CustomMwStep::SetVar {
                                key: key.to_string(),
                                expr: rewritten,
                            });
                        }
                        _ => return None,
                    }
                }
                Expression::AssignmentExpression(_) | Expression::UpdateExpression(_)
                    if !seen_next =>
                {
                    let (rewritten, used_call, used_await) = rewrite_mutable_local_mutation(
                        &es.expression,
                        false,
                        c_name,
                        &local_renames,
                        &mutable_locals,
                        is_async_fn,
                        official,
                        &wrapped,
                    )?;
                    if (used_await || (is_async_fn && used_call))
                        && custom_steps_first_async_idx.is_none()
                    {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= used_call;
                    custom_steps_is_async |= used_await;
                    custom_steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
                }
                _ => return None,
            },
            _ => return None,
        }
    }

    if !seen_next {
        return None;
    }
    if pre_dyn
        .iter()
        .any(|(k, v)| k == "set-cookie" || v.starts_with("__pyris_chd"))
        && custom_steps.iter().any(CustomMwStep::has_any_guard)
    {
        return None;
    }
    Some(StaticHeaderMw {
        pre,
        pre_dyn,
        post,
        custom_steps,
        custom_steps_has_user_call,
        custom_steps_is_async,
        custom_steps_first_async_idx: if custom_steps_is_async {
            custom_steps_first_async_idx
        } else {
            None
        },
        custom_post_steps,
        custom_post_has_user_call,
        custom_post_is_async,
        ..Default::default()
    })
}

pub(super) fn fuse_static_mws_headers(
    mws: &[StaticHeaderMw],
    default_ct: Option<&str>,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for mw in mws {
        for (k, v) in &mw.pre {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    if let Some(ct) = default_ct {
        headers
            .entry("content-type".to_string())
            .or_insert_with(|| ct.to_string());
    }
    for mw in mws.iter().rev() {
        for (k, v) in &mw.post {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &mw.post_delete {
            headers.remove(&k.to_ascii_lowercase());
        }
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_static_header_mw_rejects_multi_stmt_and_malformed_snippets() {
        let mut official = OfficialMwBindings::default();
        official.powered_by.insert("poweredBy".to_string());

        let valid = extract_static_header_middleware("poweredBy()", &official)
            .expect("valid poweredBy() must fuse");
        assert_eq!(
            valid.post,
            vec![("x-powered-by".to_string(), "Hono".to_string())]
        );

        // Two top-level statements with zero parse diagnostics (`body.len() == 2`) must return None.
        assert!(
            extract_static_header_middleware("poweredBy()); (extra", &official).is_none(),
            "multi-statement snippet must be rejected"
        );
        // Syntax error with non-empty diagnostics must also return None.
        assert!(
            extract_static_header_middleware("poweredBy(", &official).is_none(),
            "syntax-error snippet must be rejected"
        );
    }
}


