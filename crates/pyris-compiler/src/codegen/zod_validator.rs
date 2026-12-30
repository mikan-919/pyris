//! Zero-Context AOT parsing and code generation for `@hono/zod-validator` (`zValidator`).
//!
//! Supports all six Hono validation targets (`json`, `form`, `query`, `param`, `header`, `cookie`)
//! as well as the optional 3rd-argument custom hook `zValidator(target, schema, (result, c) => ...)`.

use std::collections::{BTreeMap, HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::trie::TrieParam;
use super::FusedHeaderPool;
use super::dispatch::{emit_custom_guard_return, emit_fast_decode};
use super::inliner::{InlineKind, InlineResponse};
use super::middleware_fusion::{CustomMwStep, OfficialMwBindings, StaticHeaderMw};

#[derive(Clone)]
pub(super) struct ZodValidatorHook {
    pub(super) result_ident: Option<String>,
    pub(super) steps: Vec<CustomMwStep>,
    pub(super) tail_return: Option<(InlineResponse, bool)>,
}

#[derive(Clone)]
pub(super) struct ZodValidatorGuard {
    pub(super) target: String,
    pub(super) schema_expr: String,
    /// True when `target == "header"` and the statically resolved `z.object(...)` shape
    /// uses exclusively lowercase header names (safe to pass `Object.fromEntries(request.headers)` directly).
    pub(super) header_all_lowercase: bool,
    /// Optional 3rd-argument hook `(result, c) => ...` fused into Zero-Context AOT.
    pub(super) hook: Option<ZodValidatorHook>,
}

/// Returns `true` if `schema_expr` (inline or top-level `const` reference in `schema_defs`)
/// statically resolves to a `z.object({ ... })` (optionally chained with `.transform()`, `.pipe()`,
/// `.refine()`, etc.) whose declared keys are all strictly ASCII lowercase.
pub(super) fn is_zod_header_schema_all_lowercase(
    schema_expr: &str,
    schema_defs: &HashMap<String, String>,
) -> bool {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey, Statement};

    fn check_expr(
        mut expr: &Expression<'_>,
        schema_defs: &HashMap<String, String>,
        visited: &mut HashSet<String>,
    ) -> bool {
        loop {
            while let Expression::ParenthesizedExpression(p) = expr {
                expr = &p.expression;
            }
            if let Expression::Identifier(id) = expr {
                let name = id.name.as_str();
                if !visited.insert(name.to_string()) {
                    return false;
                }
                let Some(def_src) = schema_defs.get(name) else {
                    return false;
                };
                let wrapped = format!("({def_src});");
                let alloc = Allocator::default();
                let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
                if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
                    return false;
                }
                let Statement::ExpressionStatement(es) = &parsed.program.body[0] else {
                    return false;
                };
                return check_expr(&es.expression, schema_defs, visited);
            }
            let Expression::CallExpression(call) = expr else {
                return false;
            };
            let mut callee = &call.callee;
            while let Expression::ParenthesizedExpression(p) = callee {
                callee = &p.expression;
            }
            let Expression::StaticMemberExpression(mem) = callee else {
                return false;
            };
            let method = mem.property.name.as_str();
            let mut recv = &mem.object;
            while let Expression::ParenthesizedExpression(p) = recv {
                recv = &p.expression;
            }
            if method == "object" || method == "strictObject" || method == "looseObject" {
                if !matches!(recv, Expression::Identifier(_)) || call.arguments.len() != 1 {
                    return false;
                }
                let Some(mut arg) = call.arguments[0].as_expression() else {
                    return false;
                };
                while let Expression::ParenthesizedExpression(p) = arg {
                    arg = &p.expression;
                }
                let Expression::ObjectExpression(obj) = arg else {
                    return false;
                };
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return false;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                            let Some(v) = s.value.as_str() else {
                                return false;
                            };
                            v
                        }
                        _ => return false,
                    };
                    if key.bytes().any(|b| b.is_ascii_uppercase()) {
                        return false;
                    }
                }
                return true;
            }
            if matches!(
                method,
                "transform"
                    | "pipe"
                    | "refine"
                    | "superRefine"
                    | "check"
                    | "overwrite"
                    | "readonly"
                    | "describe"
                    | "meta"
                    | "brand"
                    | "strict"
                    | "passthrough"
                    | "strip"
            ) {
                expr = recv;
                continue;
            }
            return false;
        }
    }

    let wrapped = format!("({schema_expr});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ExpressionStatement(es) = &parsed.program.body[0] else {
        return false;
    };
    let mut visited = HashSet::new();
    check_expr(&es.expression, schema_defs, &mut visited)
}

/// Extract static object literal `{ "X-Foo": request.headers.get("x-foo") ?? void 0, ... }`
/// when a `zValidator("header", z.object({ ... }))` schema is an inline `z.object(...)`
/// with <= 8 static keys.
pub(super) fn try_extract_static_zod_header_obj(schema_expr: &str) -> Option<String> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey, Statement};

    fn peel_to_z_object<'a>(
        mut expr: &'a Expression<'a>,
    ) -> Option<&'a oxc_ast::ast::ObjectExpression<'a>> {
        loop {
            while let Expression::ParenthesizedExpression(p) = expr {
                expr = &p.expression;
            }
            let Expression::CallExpression(call) = expr else {
                return None;
            };
            let mut callee = &call.callee;
            while let Expression::ParenthesizedExpression(p) = callee {
                callee = &p.expression;
            }
            let Expression::StaticMemberExpression(mem) = callee else {
                return None;
            };
            let method = mem.property.name.as_str();
            let mut recv = &mem.object;
            while let Expression::ParenthesizedExpression(p) = recv {
                recv = &p.expression;
            }
            if method == "object" {
                if matches!(recv, Expression::Identifier(_)) && call.arguments.len() == 1 {
                    let mut arg = call.arguments[0].as_expression()?;
                    while let Expression::ParenthesizedExpression(p) = arg {
                        arg = &p.expression;
                    }
                    if let Expression::ObjectExpression(obj) = arg {
                        return Some(obj);
                    }
                }
                return None;
            }
            if matches!(
                method,
                "transform"
                    | "pipe"
                    | "refine"
                    | "superRefine"
                    | "check"
                    | "overwrite"
                    | "readonly"
                    | "describe"
                    | "meta"
                    | "brand"
            ) {
                expr = recv;
                continue;
            }
            return None;
        }
    }

    let wrapped = format!("({schema_expr});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let obj = peel_to_z_object(&stmt.expression)?;
    if obj.properties.is_empty() || obj.properties.len() > 8 {
        return None;
    }
    let mut seen_lower = HashSet::<String>::new();
    let mut fields = Vec::with_capacity(obj.properties.len());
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
        if key.is_empty() {
            return None;
        }
        let lower = key.to_ascii_lowercase();
        if !seen_lower.insert(lower.clone()) {
            return None;
        }
        fields.push(format!("{key:?}: request.headers.get({lower:?}) ?? void 0"));
    }
    Some(format!("{{ {} }}", fields.join(", ")))
}

fn parse_zod_validator_hook(
    fn_expr: &oxc_ast::ast::Expression<'_>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<ZodValidatorHook> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, Statement, UnaryOperator,
        VariableDeclarationKind,
    };

    let (is_async_fn, params, func_body) = match fn_expr {
        Expression::ArrowFunctionExpression(arrow) => {
            let ArrowFunctionBody::FunctionBody(body) = &arrow.body else {
                return None;
            };
            (arrow.r#async, &arrow.params, body.as_ref())
        }
        Expression::FunctionExpression(func) => {
            let body = func.body.as_ref()?;
            (func.r#async, &func.params, body.as_ref())
        }
        _ => return None,
    };

    if params.rest.is_some() || params.items.len() > 2 {
        return None;
    }
    let result_name = match params.items.first() {
        Some(p) => {
            let BindingPattern::BindingIdentifier(id) = &p.pattern else {
                return None;
            };
            Some(id.name.as_str())
        }
        None => None,
    };
    let c_name = match params.items.get(1) {
        Some(p) => {
            let BindingPattern::BindingIdentifier(id) = &p.pattern else {
                return None;
            };
            id.name.as_str()
        }
        None => "",
    };
    if let Some(rn) = result_name {
        if rn == c_name {
            return None;
        }
    }

    let mut local_renames: Vec<(String, String)> = Vec::new();
    let result_ident = result_name.map(|rn| {
        let renamed = format!("__PYRIS_MW_{rn}");
        local_renames.push((rn.to_string(), renamed.clone()));
        renamed
    });

    let mut steps = Vec::new();
    let mut tail_return = None;

    let total = func_body.statements.len();
    for (idx, stmt) in func_body.statements.iter().enumerate() {
        let is_last = idx + 1 == total;
        match stmt {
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
                let init_expr = decl.init.as_ref()?;
                let (rewritten, _, _) = super::inliner::rewrite_safe_ctx_expr(
                    init_expr,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                let renamed = format!("__PYRIS_MW_{orig}");
                local_renames.push((orig.to_string(), renamed.clone()));
                steps.push(CustomMwStep::LocalConst {
                    ident: renamed,
                    expr: rewritten,
                });
            }
            Statement::IfStatement(ifs) => {
                if ifs.alternate.is_some() {
                    return None;
                }
                let (cond_js, _, _) = super::inliner::rewrite_safe_ctx_expr(
                    &ifs.test,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                let inner_stmt = match &ifs.consequent {
                    Statement::BlockStatement(blk) if blk.body.len() == 1 => &blk.body[0],
                    other => other,
                };
                let (guard_res, _, is_throw) = super::inliner::parse_mw_guard_response(
                    inner_stmt,
                    c_name,
                    &local_renames,
                    Vec::new(),
                    Vec::new(),
                    Some(official),
                    wrapped,
                )?;
                steps.push(CustomMwStep::Guard {
                    cond: cond_js,
                    res: guard_res,
                    is_throw,
                });
            }
            Statement::ExpressionStatement(es) => {
                if !is_async_fn || !matches!(&es.expression, Expression::AwaitExpression(_)) {
                    return None;
                }
                let (rewritten, _, _) = super::inliner::rewrite_safe_ctx_expr(
                    &es.expression,
                    c_name,
                    &local_renames,
                    true,
                    Some(official),
                    wrapped,
                )?;
                steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
            }
            Statement::ReturnStatement(ret) if is_last => {
                match &ret.argument {
                    None => {}
                    Some(Expression::Identifier(id)) if id.name.as_str() == "undefined" => {}
                    Some(Expression::UnaryExpression(u)) if u.operator == UnaryOperator::Void => {}
                    Some(_) => {
                        let (guard_res, _, is_throw) =
                            super::inliner::parse_mw_guard_response(
                                stmt,
                                c_name,
                                &local_renames,
                                Vec::new(),
                                Vec::new(),
                                Some(official),
                                wrapped,
                            )?;
                        tail_return = Some((guard_res, is_throw));
                    }
                }
            }
            _ => return None,
        }
    }

    Some(ZodValidatorHook {
        result_ident,
        steps,
        tail_return,
    })
}

/// Parse a `zValidator(target, schema[, hook])` call expression into a Zero-Context `ZodValidatorGuard`.
pub(super) fn parse_zod_validator(
    call: &oxc_ast::ast::CallExpression<'_>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<ZodValidatorGuard> {
    use oxc_ast::ast::Expression;

    if !matches!(call.arguments.len(), 2 | 3) {
        return None;
    }
    let Some(Expression::StringLiteral(target_lit)) = call.arguments[0].as_expression() else {
        return None;
    };
    let target = target_lit.value.as_str()?;
    if !matches!(target, "json" | "form" | "query" | "param" | "header" | "cookie") {
        return None;
    }
    let schema_arg = call.arguments[1].as_expression()?;
    let sp = schema_arg.span();
    let schema_expr = wrapped.get(sp.start as usize..sp.end as usize)?.to_string();
    let header_all_lowercase =
        target == "header" && is_zod_header_schema_all_lowercase(&schema_expr, &official.schema_defs);
    let hook = if call.arguments.len() == 3 {
        let hook_arg = call.arguments[2].as_expression()?;
        Some(parse_zod_validator_hook(hook_arg, official, wrapped)?)
    } else {
        None
    };

    Some(ZodValidatorGuard {
        target: target.to_string(),
        schema_expr,
        header_all_lowercase,
        hook,
    })
}

/// Emit Zero-Context JS statements for a single `ZodValidatorGuard`.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_zod_validator_guard(
    zv: &ZodValidatorGuard,
    mw_idx: usize,
    mws: &[StaticHeaderMw],
    params: &[TrieParam],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    async_guards: &mut Vec<String>,
) -> bool {
    let schema = zv.schema_expr.trim();
    let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
    let unique_target = mws
        .iter()
        .flat_map(|m| {
            m.z_validators
                .iter()
                .map(|z| z.target.as_str())
                .chain(m.hono_validators.iter().map(|h| h.target.as_str()))
        })
        .filter(|t| *t == zv.target.as_str())
        .count()
        == 1;
    let schema_recv = if !schema.is_empty()
        && !schema.starts_with('.')
        && !schema.ends_with('.')
        && schema
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'.')
    {
        schema.to_string()
    } else {
        format!("({schema})")
    };
    let res_var_name = if unique_target {
        format!("__zv_res{mw_idx}")
    } else {
        "__zv_res".to_string()
    };
    let in_var_name = if unique_target {
        format!("__zv_in{mw_idx}")
    } else {
        "__zv_in".to_string()
    };
    let zv_400_res = InlineResponse {
        kind: InlineKind::Json,
        body_expr: format!("JSON.stringify({res_var_name})"),
        status: 400,
        status_expr: None,
        extra_headers: Vec::new(),
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: false,
        is_async: false,
    };
    let ret_zv_400 = emit_custom_guard_return(
        &zv_400_res,
        false,
        &outer_refs,
        "",
        head_aware,
        header_pool,
    )
    .unwrap_or_else(|| {
        let mut h_json = BTreeMap::new();
        for outer in &mws[..mw_idx] {
            for (k, v) in &outer.pre {
                h_json.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
        h_json
            .entry("content-type".to_string())
            .or_insert_with(|| "application/json; charset=UTF-8".to_string());
        for outer in mws[..mw_idx].iter().rev() {
            for (k, v) in &outer.post {
                h_json.insert(k.to_ascii_lowercase(), v.clone());
            }
            for k in &outer.post_delete {
                h_json.remove(&k.to_ascii_lowercase());
            }
        }
        let json_hdr = header_pool.intern(400, h_json);
        format!("return new Response(JSON.stringify({res_var_name}), {json_hdr});")
    });

    // Build optional custom hook body (executed after safeParseAsync, before default 400 check)
    let hook_prefix = format!("__pyris_zv{mw_idx}_");
    let mut hook_stmts: Vec<String> = Vec::new();
    let mut hook_needs_raw_input = false;
    if let Some(hook) = &zv.hook {
        if let Some(rn) = &hook.result_ident {
            hook_needs_raw_input = true;
            let bound_name = rn.replace("__PYRIS_MW_", &hook_prefix);
            hook_stmts.push(format!(
                "const {bound_name} = {{ data: {in_var_name}, ...{res_var_name}, target: {:?} }};",
                zv.target
            ));
        }
        for step in &hook.steps {
            match step {
                CustomMwStep::LocalConst { ident, expr } => {
                    let local_id = ident.replace("__PYRIS_MW_", &hook_prefix);
                    let local_expr = expr.replace("__PYRIS_MW_", &hook_prefix);
                    hook_stmts.push(format!("const {local_id} = {local_expr};"));
                }
                CustomMwStep::DestructDecl {
                    is_const,
                    pattern_js,
                    expr,
                    ..
                } => {
                    let kw = if *is_const { "const" } else { "let" };
                    let pat = pattern_js.replace("__PYRIS_MW_", &hook_prefix);
                    let local_expr = expr.replace("__PYRIS_MW_", &hook_prefix);
                    hook_stmts.push(format!("{kw} {pat} = {local_expr};"));
                }
                CustomMwStep::Stmt(stmt) => {
                    hook_stmts.push(stmt.replace("__PYRIS_MW_", &hook_prefix));
                }
                CustomMwStep::Guard { cond, res, is_throw } => {
                    let cond_js = cond.replace("__PYRIS_MW_", &hook_prefix);
                    let Some(ret_stmt) = emit_custom_guard_return(
                        res,
                        *is_throw,
                        &outer_refs,
                        &hook_prefix,
                        head_aware,
                        header_pool,
                    ) else {
                        return false;
                    };
                    hook_stmts.push(format!("if ({cond_js}) {ret_stmt}"));
                }
                CustomMwStep::SetVar { .. }
                | CustomMwStep::If { .. }
                | CustomMwStep::Try { .. }
                | CustomMwStep::Switch { .. }
                | CustomMwStep::Loop { .. } => return false,
            }
        }
        if let Some((tail_res, is_throw)) = &hook.tail_return {
            let Some(ret_stmt) = emit_custom_guard_return(
                tail_res,
                *is_throw,
                &outer_refs,
                &hook_prefix,
                head_aware,
                header_pool,
            ) else {
                return false;
            };
            hook_stmts.push(ret_stmt);
        }
    }
    let hook_block = if hook_stmts.is_empty() {
        String::new()
    } else {
        format!("{} ", hook_stmts.join(" "))
    };

    let emit_zv_simple = |target_name: &str, input_expr: String| -> String {
        let (in_decl, parse_arg) = if hook_needs_raw_input {
            (format!("const {in_var_name} = {input_expr}; "), in_var_name.clone())
        } else {
            (String::new(), input_expr)
        };
        if unique_target {
            format!(
                "{in_decl}const {res_var_name} = await {schema_recv}.safeParseAsync({parse_arg}); {hook_block}if (!{res_var_name}.success) {{ {ret_zv_400} }} const __pyris_valid_{target_name} = {res_var_name}.data;"
            )
        } else {
            format!(
                "let __pyris_valid_{target_name}; {{ {in_decl}const {res_var_name} = await {schema_recv}.safeParseAsync({parse_arg}); {hook_block}if (!{res_var_name}.success) {{ {ret_zv_400} }} __pyris_valid_{target_name} = {res_var_name}.data; }}"
            )
        }
    };

    match zv.target.as_str() {
        "json" => {
            let bad_json_res = InlineResponse {
                kind: InlineKind::Body,
                body_expr: "\"Malformed JSON in request body\"".to_string(),
                status: 400,
                status_expr: None,
                extra_headers: Vec::new(),
                dyn_headers: Vec::new(),
                preamble: Vec::new(),
                steps: Vec::new(),
                has_user_call: false,
                is_async: false,
            };
            let ret_bad_json = emit_custom_guard_return(
                &bad_json_res,
                true,
                &outer_refs,
                "",
                head_aware,
                header_pool,
            )
            .unwrap_or_else(|| {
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
                format!("return new Response(\"Malformed JSON in request body\", {bad_hdr});")
            });
            if unique_target {
                async_guards.push(format!(
                    "const __ct{mw_idx} = request.headers.get(\"content-type\"); let {in_var_name}; if (!__ct{mw_idx} || !__JSON_CT_RE.test(__ct{mw_idx})) {{ {in_var_name} = {{}}; }} else {{ try {{ {in_var_name} = await request.json(); }} catch {{ {ret_bad_json} }} }} const {res_var_name} = await {schema_recv}.safeParseAsync({in_var_name}); {hook_block}if (!{res_var_name}.success) {{ {ret_zv_400} }} const __pyris_valid_json = {res_var_name}.data;"
                ));
            } else {
                async_guards.push(format!(
                    "let __pyris_valid_json; {{ const __ct = request.headers.get(\"content-type\"); let {in_var_name}; if (!__ct || !__JSON_CT_RE.test(__ct)) {{ {in_var_name} = {{}}; }} else {{ try {{ {in_var_name} = await request.json(); }} catch {{ {ret_bad_json} }} }} const {res_var_name} = await {schema_recv}.safeParseAsync({in_var_name}); {hook_block}if (!{res_var_name}.success) {{ {ret_zv_400} }} __pyris_valid_json = {res_var_name}.data; }}"
                ));
            }
        }
        "form" => {
            let bad_form_res = InlineResponse {
                kind: InlineKind::Body,
                body_expr: format!("{in_var_name}.__pyris_form_err"),
                status: 400,
                status_expr: None,
                extra_headers: Vec::new(),
                dyn_headers: Vec::new(),
                preamble: Vec::new(),
                steps: Vec::new(),
                has_user_call: false,
                is_async: false,
            };
            let ret_bad_form = emit_custom_guard_return(
                &bad_form_res,
                true,
                &outer_refs,
                "",
                head_aware,
                header_pool,
            )
            .unwrap_or_else(|| {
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
                format!("return new Response({in_var_name}.__pyris_form_err, {bad_hdr});")
            });
            if unique_target {
                async_guards.push(format!(
                    "const {in_var_name} = await __pyris_zval_form(request); if ({in_var_name} && \"__pyris_form_err\" in {in_var_name}) {{ {ret_bad_form} }} const {res_var_name} = await {schema_recv}.safeParseAsync({in_var_name}); {hook_block}if (!{res_var_name}.success) {{ {ret_zv_400} }} const __pyris_valid_form = {res_var_name}.data;"
                ));
            } else {
                async_guards.push(format!(
                    "let __pyris_valid_form; {{ const {in_var_name} = await __pyris_zval_form(request); if ({in_var_name} && \"__pyris_form_err\" in {in_var_name}) {{ {ret_bad_form} }} const {res_var_name} = await {schema_recv}.safeParseAsync({in_var_name}); {hook_block}if (!{res_var_name}.success) {{ {ret_zv_400} }} __pyris_valid_form = {res_var_name}.data; }}"
                ));
            }
        }
        "query" => {
            async_guards.push(emit_zv_simple(
                "query",
                "__pyris_query_obj(__url, __queryStart)".to_string(),
            ));
        }
        "param" => {
            let mut seen = HashSet::<&str>::new();
            let mut fields: Vec<String> = Vec::new();
            for p in params.iter().rev() {
                if seen.insert(p.name.as_str()) {
                    let val = emit_fast_decode(&p.expr, p.safe_raw);
                    fields.push(format!("{:?}: {val}", p.name));
                }
            }
            fields.reverse();
            let param_obj = format!("{{ {} }}", fields.join(", "));
            async_guards.push(emit_zv_simple("param", param_obj));
        }
        "header" => {
            if let Some(inline_obj) = try_extract_static_zod_header_obj(schema) {
                async_guards.push(emit_zv_simple("header", inline_obj));
            } else if zv.header_all_lowercase {
                async_guards.push(emit_zv_simple(
                    "header",
                    "Object.fromEntries(request.headers)".to_string(),
                ));
            } else {
                async_guards.push(emit_zv_simple(
                    "header",
                    format!("__pyris_zval_hdr(request, {schema})"),
                ));
            }
        }
        "cookie" => {
            async_guards.push(emit_zv_simple(
                "cookie",
                "__pyris_cookies_obj(request)".to_string(),
            ));
        }
        _ => return false,
    }
    true
}
