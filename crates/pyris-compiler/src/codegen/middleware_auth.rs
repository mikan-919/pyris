//! Zero-Context AOT extraction for extended `hono/bearer-auth` (`verifyToken`, custom messages/headers)
//! and `hono/basic-auth` (`verifyUser`, `onAuthSuccess`, custom messages/realm) middlewares.

use super::middleware_fusion::{
    CustomMwStep, JwtAuthGuard, JwtAuthKind, OfficialMwBindings, StaticHeaderMw,
};

fn make_auth_error_res(status: u16, msg: &str, www_auth: String) -> super::inliner::InlineResponse {
    super::inliner::InlineResponse {
        kind: super::inliner::InlineKind::Body,
        body_expr: format!("{msg:?}"),
        status,
        status_expr: None,
        extra_headers: vec![("WWW-Authenticate".to_string(), www_auth)],
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: false,
        is_async: false,
    }
}

/// Lower a `verifyToken(token, c)` or `verifyUser(u, p, c)` block body directly into
/// `CustomMwStep`s when it contains top-level `c.set("k", expr)` statements (so downstream
/// handlers reading `c.get("k")` promote to Zero-Context variables!).
fn try_extract_auth_verify_steps(
    fn_expr: &oxc_ast::ast::Expression<'_>,
    val_placeholders: &[&str],
    fail_res: &super::inliner::InlineResponse,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<(Vec<CustomMwStep>, bool, bool)> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, Statement, VariableDeclarationKind,
    };
    let expr = fn_expr.without_parentheses();
    let (is_async_fn, params, body) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            let ArrowFunctionBody::FunctionBody(body) = &arrow.body else {
                return None;
            };
            (arrow.r#async, &arrow.params, body.as_ref())
        }
        Expression::FunctionExpression(func) if !func.generator => {
            (func.r#async, &func.params, func.body.as_ref()?.as_ref())
        }
        _ => return None,
    };
    if params.rest.is_some() || params.items.len() > val_placeholders.len() + 1 {
        return None;
    }
    let mut local_renames: Vec<(String, String)> = Vec::new();
    let val_count = params.items.len().min(val_placeholders.len());
    for (i, item) in params.items[..val_count].iter().enumerate() {
        let BindingPattern::BindingIdentifier(id) = &item.pattern else {
            return None;
        };
        local_renames.push((id.name.as_str().to_string(), val_placeholders[i].to_string()));
    }
    let c_name = if let Some(cp) = params.items.get(val_placeholders.len()) {
        let BindingPattern::BindingIdentifier(id) = &cp.pattern else {
            return None;
        };
        id.name.as_str()
    } else {
        return None;
    };
    let (last_stmt, prefix_stmts) = body.statements.split_last()?;
    let Statement::ReturnStatement(ret) = last_stmt else {
        return None;
    };
    let ret_arg = ret.argument.as_ref()?;
    let mut saw_c_set = false;
    let mut steps = Vec::new();
    let mut has_user_call = false;
    let mut is_async = false;
    for (idx, s) in prefix_stmts.iter().enumerate() {
        match s {
            Statement::VariableDeclaration(vd) => {
                if vd.kind != VariableDeclarationKind::Const || vd.declarations.len() != 1 {
                    return None;
                }
                let decl = &vd.declarations[0];
                let BindingPattern::BindingIdentifier(id) = &decl.id else {
                    return None;
                };
                let orig = id.name.as_str();
                if orig == c_name || local_renames.iter().any(|(k, _)| k == orig) {
                    return None;
                }
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    decl.init.as_ref()?,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= used_call;
                is_async |= used_await || (is_async_fn && used_call);
                let renamed = format!("__PYRIS_MW_av{idx}_{orig}");
                local_renames.push((orig.to_string(), renamed.clone()));
                steps.push(CustomMwStep::LocalConst {
                    ident: renamed,
                    expr: rewritten,
                });
            }
            Statement::IfStatement(ifs) if ifs.alternate.is_none() => {
                let inner = match &ifs.consequent {
                    Statement::BlockStatement(b) if b.body.len() == 1 => &b.body[0],
                    other => other,
                };
                let Statement::ReturnStatement(rs) = inner else {
                    return None;
                };
                let Some(Expression::BooleanLiteral(bl)) = rs.argument.as_ref() else {
                    return None;
                };
                if bl.value {
                    return None;
                }
                let (cond_js, cond_call, cond_await) = super::inliner::rewrite_safe_ctx_expr(
                    &ifs.test,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= cond_call;
                is_async |= cond_await || (is_async_fn && cond_call);
                steps.push(CustomMwStep::Guard {
                    cond: cond_js,
                    res: fail_res.clone(),
                    is_throw: true,
                });
            }
            Statement::ExpressionStatement(es) => {
                let Expression::CallExpression(call) = &es.expression else {
                    return None;
                };
                let Expression::StaticMemberExpression(mem) = &call.callee else {
                    return None;
                };
                if !matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    || mem.property.name.as_str() != "set"
                    || call.arguments.len() != 2
                {
                    return None;
                }
                let Some(Expression::StringLiteral(k_lit)) = call.arguments[0].as_expression()
                else {
                    return None;
                };
                let key = k_lit.value.as_str()?;
                if key.is_empty() {
                    return None;
                }
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    call.arguments[1].as_expression()?,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= used_call;
                is_async |= used_await || (is_async_fn && used_call);
                saw_c_set = true;
                steps.push(CustomMwStep::SetVar {
                    key: key.to_string(),
                    expr: rewritten,
                });
            }
            _ => return None,
        }
    }
    if !saw_c_set {
        return None;
    }
    // If `c.set(...)` was already executed, final `return` must be `return true;` so variables
    // are not set on failed authentication unless an earlier `if (...) return false;` guarded it.
    if !matches!(ret_arg, Expression::BooleanLiteral(b) if b.value) {
        return None;
    }
    Some((steps, is_async, has_user_call))
}

fn extract_nested_message_opt(expr: &oxc_ast::ast::Expression<'_>) -> Option<Option<String>> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let Expression::ObjectExpression(obj) = expr else {
        return None;
    };
    let mut msg = None;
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
        if key == "message" {
            let Expression::StringLiteral(s) = &p.value else {
                return None;
            };
            msg = Some(s.value.as_str()?.to_string());
        } else {
            return None;
        }
    }
    Some(msg)
}

pub(super) fn extract_bearer_auth_extended<'a>(
    obj: &'a oxc_ast::ast::ObjectExpression<'a>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let mut tokens: Option<Vec<String>> = None;
    let mut verify_fn: Option<&'a Expression<'a>> = None;
    let mut realm = String::new();
    let mut prefix = "Bearer".to_string();
    let mut header_name = "Authorization".to_string();
    let mut no_auth_msg = "Unauthorized".to_string();
    let mut bad_hdr_msg = "Bad Request".to_string();
    let mut bad_tok_msg = "Unauthorized".to_string();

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
            "token" => {
                if let Some(tok) = official.resolve_const_str(&p.value) {
                    tokens = Some(vec![tok.to_string()]);
                } else if let Expression::ArrayExpression(arr) = &p.value {
                    let mut list = Vec::with_capacity(arr.elements.len());
                    for el in &arr.elements {
                        let Some(el_expr) = el.as_expression() else {
                            return None;
                        };
                        let tok = official.resolve_const_str(el_expr)?;
                        list.push(tok.to_string());
                    }
                    tokens = Some(list);
                } else {
                    return None;
                }
            }
            "verifyToken" => {
                verify_fn = Some(&p.value);
            }
            "realm" => {
                realm = official.resolve_const_str(&p.value)?.to_string();
            }
            "prefix" => {
                prefix = official.resolve_const_str(&p.value)?.to_string();
            }
            "headerName" => {
                let v = official.resolve_const_str(&p.value)?;
                if !v.is_empty() {
                    header_name = v.to_string();
                }
            }
            "noAuthenticationHeaderMessage" => {
                no_auth_msg = official.resolve_const_str(&p.value)?.to_string();
            }
            "invalidAuthenticationHeaderMessage" => {
                bad_hdr_msg = official.resolve_const_str(&p.value)?.to_string();
            }
            "invalidTokenMessage" => {
                bad_tok_msg = official.resolve_const_str(&p.value)?.to_string();
            }
            "noAuthenticationHeader" => {
                if let Some(m) = extract_nested_message_opt(&p.value)? {
                    no_auth_msg = m;
                }
            }
            "invalidAuthenticationHeader" => {
                if let Some(m) = extract_nested_message_opt(&p.value)? {
                    bad_hdr_msg = m;
                }
            }
            "invalidToken" => {
                if let Some(m) = extract_nested_message_opt(&p.value)? {
                    bad_tok_msg = m;
                }
            }
            _ => return None,
        }
    }
    if verify_fn.is_none() && tokens.is_none() {
        return None;
    }

    let hname_low = header_name.to_ascii_lowercase();
    let escaped_realm = realm.replace('\\', "\\\\").replace('"', "\\\"");
    let www_prefix = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix} ")
    };

    let mut custom_steps = Vec::new();
    custom_steps.push(CustomMwStep::LocalConst {
        ident: "__PYRIS_MW_bh".to_string(),
        expr: format!("request.headers.get({hname_low:?})"),
    });
    custom_steps.push(CustomMwStep::Guard {
        cond: "!__PYRIS_MW_bh".to_string(),
        res: make_auth_error_res(
            401,
            &no_auth_msg,
            format!("{www_prefix}realm=\"{escaped_realm}\""),
        ),
        is_throw: true,
    });
    let tok_extract = if prefix.is_empty() {
        "__PYRIS_MW_bh".to_string()
    } else {
        let p_low = prefix.to_ascii_lowercase();
        let plen = prefix.len();
        format!(
            "(__PYRIS_MW_bh.toLowerCase().startsWith({p_low:?}) && __PYRIS_MW_bh.charCodeAt({plen}) === 32 ? __PYRIS_MW_bh.slice({plen}).trimStart() : \"\")"
        )
    };
    custom_steps.push(CustomMwStep::LocalConst {
        ident: "__PYRIS_MW_bt".to_string(),
        expr: tok_extract,
    });
    custom_steps.push(CustomMwStep::Guard {
        cond: "!__PYRIS_MW_bt || !/^[A-Za-z0-9._~+/-]+=*$/.test(__PYRIS_MW_bt)".to_string(),
        res: make_auth_error_res(
            400,
            &bad_hdr_msg,
            format!("{www_prefix}error=\"invalid_request\""),
        ),
        is_throw: true,
    });

    let fail_401 = make_auth_error_res(
        401,
        &bad_tok_msg,
        format!("{www_prefix}error=\"invalid_token\""),
    );
    let mut is_async = false;
    let mut has_user_call = false;
    let first_async_idx = custom_steps.len();

    if let Some(vt_expr) = verify_fn {
        if let Some((extra_steps, st_async, st_call)) =
            try_extract_auth_verify_steps(vt_expr, &["__PYRIS_MW_bt"], &fail_401, official, wrapped)
        {
            is_async = st_async;
            has_user_call = st_call;
            custom_steps.extend(extra_steps);
        } else {
            let cb = super::inliner::rewrite_mw_callback_fn(
                vt_expr,
                &["__PYRIS_MW_bt"],
                Some(official),
                wrapped,
            )?;
            is_async = cb.is_async;
            has_user_call = cb.has_user_call;
            custom_steps.push(CustomMwStep::Guard {
                cond: format!("!{}", cb.expr_js),
                res: fail_401,
                is_throw: true,
            });
        }
    } else if let Some(tok_list) = tokens {
        let cond = if tok_list.is_empty() {
            "true".to_string()
        } else {
            tok_list
                .iter()
                .map(|t| format!("__PYRIS_MW_bt !== {t:?}"))
                .collect::<Vec<_>>()
                .join(" && ")
        };
        custom_steps.push(CustomMwStep::Guard {
            cond,
            res: fail_401,
            is_throw: true,
        });
    }

    Some(StaticHeaderMw {
        custom_steps,
        custom_steps_has_user_call: has_user_call,
        custom_steps_is_async: is_async,
        custom_steps_first_async_idx: is_async.then_some(first_async_idx),
        ..Default::default()
    })
}

pub(super) fn extract_basic_auth_extended<'a>(
    obj: &'a oxc_ast::ast::ObjectExpression<'a>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, ObjectPropertyKind, PropertyKey, Statement};
    let mut verify_fn: Option<&'a Expression<'a>> = None;
    let mut on_success_fn: Option<&'a Expression<'a>> = None;
    let mut realm = "Secure Area".to_string();
    let mut invalid_msg = "Unauthorized".to_string();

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
            "verifyUser" => verify_fn = Some(&p.value),
            "onAuthSuccess" => on_success_fn = Some(&p.value),
            "realm" => {
                let v = official.resolve_const_str(&p.value)?;
                if !v.is_empty() {
                    realm = v.to_string();
                }
            }
            "invalidUserMessage" => {
                let v = official.resolve_const_str(&p.value)?;
                if !v.is_empty() {
                    invalid_msg = v.to_string();
                }
            }
            _ => return None,
        }
    }
    let vu_expr = verify_fn?;
    let escaped_realm = realm.replace('\\', "\\\\").replace('"', "\\\"");
    let fail_401 = make_auth_error_res(
        401,
        &invalid_msg,
        format!("Basic realm=\"{escaped_realm}\""),
    );

    let mut custom_steps = Vec::new();
    custom_steps.push(CustomMwStep::LocalConst {
        ident: "__PYRIS_MW_bc".to_string(),
        expr: "__pyris_basic_creds(request)".to_string(),
    });
    custom_steps.push(CustomMwStep::Guard {
        cond: "!__PYRIS_MW_bc".to_string(),
        res: fail_401.clone(),
        is_throw: true,
    });

    let mut is_async = false;
    let mut has_user_call = false;
    let mut first_async_idx: Option<usize> = None;

    if let Some((extra_steps, st_async, st_call)) = try_extract_auth_verify_steps(
        vu_expr,
        &["__PYRIS_MW_bc[0]", "__PYRIS_MW_bc[1]"],
        &fail_401,
        official,
        wrapped,
    ) {
        if st_async {
            first_async_idx = Some(custom_steps.len());
        }
        is_async |= st_async;
        has_user_call |= st_call;
        custom_steps.extend(extra_steps);
    } else {
        let cb = super::inliner::rewrite_mw_callback_fn(
            vu_expr,
            &["__PYRIS_MW_bc[0]", "__PYRIS_MW_bc[1]"],
            Some(official),
            wrapped,
        )?;
        if cb.is_async {
            first_async_idx = Some(custom_steps.len());
        }
        is_async |= cb.is_async;
        has_user_call |= cb.has_user_call;
        custom_steps.push(CustomMwStep::Guard {
            cond: format!("!{}", cb.expr_js),
            res: fail_401,
            is_throw: true,
        });
    }

    if let Some(os_expr) = on_success_fn {
        let os_unwrapped = os_expr.without_parentheses();
        let Expression::ArrowFunctionExpression(arrow) = os_unwrapped else {
            return None;
        };
        if arrow.params.rest.is_some() || arrow.params.items.len() > 2 {
            return None;
        }
        let c_name = if let Some(p0) = arrow.params.items.first() {
            let BindingPattern::BindingIdentifier(id) = &p0.pattern else {
                return None;
            };
            id.name.as_str()
        } else {
            ""
        };
        let mut renames = Vec::new();
        if let Some(p1) = arrow.params.items.get(1) {
            let BindingPattern::BindingIdentifier(id) = &p1.pattern else {
                return None;
            };
            renames.push((id.name.as_str().to_string(), "__PYRIS_MW_bc[0]".to_string()));
        }
        let mut push_c_set_or_stmt = |e: &Expression<'_>| -> Option<()> {
            if let Expression::CallExpression(call) = e {
                if let Expression::StaticMemberExpression(mem) = &call.callee {
                    if matches!(&mem.object, Expression::Identifier(id) if !c_name.is_empty() && id.name.as_str() == c_name)
                        && mem.property.name.as_str() == "set"
                        && call.arguments.len() == 2
                    {
                        let Some(Expression::StringLiteral(k_lit)) =
                            call.arguments[0].as_expression()
                        else {
                            return None;
                        };
                        let key = k_lit.value.as_str()?;
                        if key.is_empty() {
                            return None;
                        }
                        let (rewritten, used_call, used_await) =
                            super::inliner::rewrite_safe_ctx_expr(
                                call.arguments[1].as_expression()?,
                                c_name,
                                &renames,
                                arrow.r#async,
                                Some(official),
                                wrapped,
                            )?;
                        if (used_await || (arrow.r#async && used_call)) && first_async_idx.is_none()
                        {
                            first_async_idx = Some(custom_steps.len());
                        }
                        is_async |= used_await || (arrow.r#async && used_call);
                        has_user_call |= used_call;
                        custom_steps.push(CustomMwStep::SetVar {
                            key: key.to_string(),
                            expr: rewritten,
                        });
                        return Some(());
                    }
                }
            }
            let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                e,
                c_name,
                &renames,
                arrow.r#async,
                Some(official),
                wrapped,
            )?;
            if (used_await || (arrow.r#async && used_call)) && first_async_idx.is_none() {
                first_async_idx = Some(custom_steps.len());
            }
            is_async |= used_await || (arrow.r#async && used_call);
            has_user_call |= used_call;
            custom_steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
            Some(())
        };
        if let Some(e) = arrow.body.as_expression() {
            push_c_set_or_stmt(e)?;
        } else if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
            for st in &body.statements {
                let Statement::ExpressionStatement(es) = st else {
                    return None;
                };
                push_c_set_or_stmt(&es.expression)?;
            }
        } else {
            return None;
        }
    }

    Some(StaticHeaderMw {
        custom_steps,
        custom_steps_has_user_call: has_user_call,
        custom_steps_is_async: is_async,
        custom_steps_first_async_idx: if is_async { first_async_idx } else { None },
        ..Default::default()
    })
}

pub(super) fn extract_jwt_or_jwk_mw<'a>(
    obj: &'a oxc_ast::ast::ObjectExpression<'a>,
    is_jwt: bool,
    is_jwk: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};

    let mut secret: Option<String> = None;
    let mut alg: Option<String> = None;
    let mut keys_expr: Option<String> = None;
    let mut jwks_uri: Option<String> = None;
    let mut jwk_algs: Option<Vec<String>> = None;
    let mut allow_anon = false;
    let mut header_name = "authorization".to_string();
    let mut cookie: Option<String> = None;
    let mut realm: Option<String> = None;
    let mut nbf = true;
    let mut exp = true;
    let mut iat = true;
    let mut iss: Option<String> = None;
    let mut aud: Option<Vec<String>> = None;
    let mut typ: Option<String> = None;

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
            "secret" if is_jwt => {
                let v = official.resolve_const_str(&p.value)?;
                if v.is_empty() {
                    return None;
                }
                secret = Some(v.to_string());
            }
            "alg" if is_jwt => {
                let v = official.resolve_const_str(&p.value)?;
                if !matches!(v, "HS256" | "HS384" | "HS512") {
                    return None;
                }
                alg = Some(v.to_string());
            }
            "keys" if is_jwk => match &p.value {
                Expression::ArrayExpression(arr) => {
                    let slice = wrapped.get(arr.span.start as usize..arr.span.end as usize)?;
                    keys_expr = Some(slice.to_string());
                }
                Expression::Identifier(id) if id.name == "undefined" => {}
                _ => return None,
            },
            "jwks_uri" if is_jwk => {
                if let Some(v) = official.resolve_const_str(&p.value) {
                    if v.is_empty() {
                        return None;
                    }
                    jwks_uri = Some(v.to_string());
                } else if matches!(&p.value, Expression::Identifier(id) if id.name == "undefined") {
                } else {
                    return None;
                }
            }
            "alg" if is_jwk => {
                let Expression::ArrayExpression(arr) = &p.value else {
                    return None;
                };
                let mut list = Vec::with_capacity(arr.elements.len());
                for el in &arr.elements {
                    let v = official.resolve_const_str(el.as_expression()?)?;
                    if !matches!(
                        v,
                        "RS256"
                            | "RS384"
                            | "RS512"
                            | "PS256"
                            | "PS384"
                            | "PS512"
                            | "ES256"
                            | "ES384"
                            | "ES512"
                            | "EdDSA"
                    ) {
                        return None;
                    }
                    list.push(v.to_string());
                }
                jwk_algs = Some(list);
            }
            "allow_anon" if is_jwk => match &p.value {
                Expression::BooleanLiteral(b) => allow_anon = b.value,
                Expression::Identifier(id) if id.name == "undefined" => {
                    allow_anon = false;
                }
                _ => return None,
            },
            "headerName" => {
                let v = official.resolve_const_str(&p.value)?;
                if v.is_empty() {
                    return None;
                }
                header_name = v.to_ascii_lowercase();
            }
            "cookie" => {
                let v = official.resolve_const_str(&p.value)?;
                if v.is_empty() {
                    return None;
                }
                cookie = Some(v.to_string());
            }
            "realm" => {
                realm = Some(official.resolve_const_str(&p.value)?.to_string());
            }
            "verification" => {
                let Expression::ObjectExpression(vobj) = &p.value else {
                    return None;
                };
                for vp in &vobj.properties {
                    let ObjectPropertyKind::ObjectProperty(vp) = vp else {
                        return None;
                    };
                    let vkey = match &vp.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    match vkey {
                        "nbf" => {
                            let Expression::BooleanLiteral(b) = &vp.value else {
                                return None;
                            };
                            nbf = b.value;
                        }
                        "exp" => {
                            let Expression::BooleanLiteral(b) = &vp.value else {
                                return None;
                            };
                            exp = b.value;
                        }
                        "iat" => {
                            let Expression::BooleanLiteral(b) = &vp.value else {
                                return None;
                            };
                            iat = b.value;
                        }
                        "iss" => {
                            iss = Some(official.resolve_const_str(&vp.value)?.to_string());
                        }
                        "typ" => {
                            let raw = official.resolve_const_str(&vp.value)?.to_ascii_lowercase();
                            let norm = raw
                                .strip_prefix("application/")
                                .unwrap_or(&raw)
                                .to_string();
                            typ = Some(norm);
                        }
                        "aud" => {
                            if let Some(v) = official.resolve_const_str(&vp.value) {
                                aud = Some(vec![v.to_string()]);
                            } else if let Expression::ArrayExpression(arr) = &vp.value {
                                let mut list = Vec::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    list.push(
                                        official.resolve_const_str(el.as_expression()?)?.to_string(),
                                    );
                                }
                                aud = Some(list);
                            } else {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }

    if is_jwt {
        if let (Some(secret), Some(alg)) = (secret, alg) {
            return Some(StaticHeaderMw {
                jwt_auths: vec![JwtAuthGuard {
                    kind: JwtAuthKind::Hmac { secret, alg },
                    header_name,
                    cookie,
                    realm,
                    nbf,
                    exp,
                    iat,
                    iss,
                    aud,
                    typ,
                }],
                ..Default::default()
            });
        }
    } else if is_jwk {
        if (keys_expr.is_some() || jwks_uri.is_some()) && jwk_algs.is_some() {
            return Some(StaticHeaderMw {
                jwt_auths: vec![JwtAuthGuard {
                    kind: JwtAuthKind::Jwk {
                        keys_expr,
                        jwks_uri,
                        algs: jwk_algs.unwrap(),
                        allow_anon,
                    },
                    header_name,
                    cookie,
                    realm,
                    nbf,
                    exp,
                    iat,
                    iss,
                    aud,
                    typ,
                }],
                ..Default::default()
            });
        }
    }
    None
}
