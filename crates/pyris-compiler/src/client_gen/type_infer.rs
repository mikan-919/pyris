//! Route handler JSON return type inference for `pyris client`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrowFunctionBody, BinaryOperator, BindingPattern,
    CallExpression, Expression, LogicalOperator, ObjectPropertyKind, Statement, UnaryOperator,
};
use oxc_parser::Parser;
use oxc_span::SourceType;

use super::schema::{extract_static_prop_name, infer_response_transformer_type};
use super::{format_prop_key, RouteInputSpecs, ValidatedTargetType};
use crate::ir::RouteEntry;

#[derive(Clone, Default)]
pub(super) struct LocalTypeEnv {
    pub(super) vars: HashMap<String, String>,
    pub(super) obj_fields: HashMap<String, BTreeMap<String, (String, bool)>>,
    valid_targets: HashMap<String, ValidatedTargetType>,
}

/// Lightweight AOT inference of `c.json(...)` return shapes from the route's final handler,
/// propagating `c.req.valid(...)` schemas, local `const` aliases, destructuring, and spreads.
pub(super) fn infer_route_json_type(route: &RouteEntry, inputs: &RouteInputSpecs) -> String {
    if let Some(resp_spec) = &inputs.response {
        return resp_spec.output_ts.clone();
    }
    let Some(handler) = route.handlers.last() else {
        return "unknown".to_string();
    };
    let handler_src = if let Some(f2) = &handler.form2 {
        &f2.final_handler_js
    } else {
        &handler.js_code
    };
    let wrapped = format!("const __h = ({handler_src});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return "unknown".to_string();
    }

    let mut env = LocalTypeEnv::default();
    let mut dh_input_fields: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for target in ["json", "query", "param", "header", "form", "body"] {
        if let Some(spec) = inputs.get_target(target) {
            env.valid_targets.insert(target.to_string(), spec.clone());
            dh_input_fields.insert(target.to_string(), (spec.output_ts.clone(), false));
        }
    }
    if !dh_input_fields.is_empty() {
        env.obj_fields
            .insert("__pyris_dh_input".to_string(), dh_input_fields);
    }

    let mut types = BTreeSet::new();
    let mut saw_non_json_return = false;

    for stmt in &parsed.program.body {
        if let Statement::VariableDeclaration(decl) = stmt {
            for declarator in &decl.declarations {
                if let Some(init) = &declarator.init {
                    let expr = unwrap_parens(init);
                    match expr {
                        Expression::ArrowFunctionExpression(arrow) => {
                            if let Some(expr_body) = arrow.body.as_expression() {
                                collect_return_expr_type(
                                    expr_body,
                                    &env,
                                    &mut types,
                                    &mut saw_non_json_return,
                                );
                            } else if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                                collect_stmts_return_types(
                                    &body.statements,
                                    &mut env,
                                    &mut types,
                                    &mut saw_non_json_return,
                                );
                            }
                        }
                        Expression::FunctionExpression(func) => {
                            if let Some(body) = &func.body {
                                collect_stmts_return_types(
                                    &body.statements,
                                    &mut env,
                                    &mut types,
                                    &mut saw_non_json_return,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let inner_ty = if types.is_empty() || saw_non_json_return {
        "unknown".to_string()
    } else {
        types.into_iter().collect::<Vec<_>>().join(" | ")
    };
    if let Some(f2) = &handler.form2 {
        if let Some(resp_src) = &f2.response {
            if let Some(transformed) = infer_response_transformer_type(resp_src, &inner_ty) {
                return transformed;
            }
        }
    }
    inner_ty
}

pub(super) fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

pub(super) fn record_var_decl_types(vd: &oxc_ast::ast::VariableDeclaration<'_>, env: &mut LocalTypeEnv) {
    for d in &vd.declarations {
        let Some(init) = &d.init else {
            continue;
        };
        let (ty, fields_opt) = infer_expr_type_with_fields(init, env);
        match &d.id {
            BindingPattern::BindingIdentifier(id) => {
                let name = id.name.as_str().to_string();
                env.vars.insert(name.clone(), ty);
                if let Some(f) = fields_opt {
                    env.obj_fields.insert(name, f);
                }
            }
            BindingPattern::ObjectPattern(obj_pat) => {
                let is_dh_input = matches!(
                    unwrap_parens(init),
                    Expression::Identifier(id) if id.name.as_str() == "__pyris_dh_input"
                );
                if let Some(fields) = &fields_opt {
                    for prop in &obj_pat.properties {
                        let Some(k) = extract_static_prop_name(&prop.key) else {
                            continue;
                        };
                        match &prop.value {
                            BindingPattern::BindingIdentifier(bind_id) => {
                                if let Some((fty, opt)) = fields.get(&k) {
                                    let resolved = if *opt {
                                        format!("{fty} | undefined")
                                    } else {
                                        fty.clone()
                                    };
                                    let bname = bind_id.name.as_str().to_string();
                                    env.vars.insert(bname.clone(), resolved);
                                    if is_dh_input {
                                        if let Some(vt) = env.valid_targets.get(&k) {
                                            if let Some(sub_fields) = &vt.output_fields {
                                                env.obj_fields.insert(bname, sub_fields.clone());
                                            }
                                        }
                                    }
                                }
                            }
                            BindingPattern::AssignmentPattern(assign) => {
                                if let BindingPattern::BindingIdentifier(bind_id) = &assign.left {
                                    let base_ty = fields.get(&k).map(|(fty, _)| fty.clone());
                                    let def_ty = infer_js_expr_ts_type(&assign.right, env);
                                    let resolved = match base_ty {
                                        Some(bt) if bt == def_ty || def_ty == "unknown" => bt,
                                        Some(bt) => format!("{bt} | {def_ty}"),
                                        None => def_ty,
                                    };
                                    env.vars.insert(bind_id.name.as_str().to_string(), resolved);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_stmts_return_types(
    stmts: &[Statement<'_>],
    env: &mut LocalTypeEnv,
    types: &mut BTreeSet<String>,
    saw_non_json: &mut bool,
) {
    for stmt in stmts {
        match stmt {
            Statement::VariableDeclaration(vd) => {
                record_var_decl_types(vd, env);
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    collect_return_expr_type(arg, env, types, saw_non_json);
                }
            }
            Statement::BlockStatement(b) => {
                let mut child_env = env.clone();
                collect_stmts_return_types(&b.body, &mut child_env, types, saw_non_json);
            }
            Statement::IfStatement(ifs) => {
                let mut then_env = env.clone();
                collect_stmt_return_types(&ifs.consequent, &mut then_env, types, saw_non_json);
                if let Some(alt) = &ifs.alternate {
                    let mut alt_env = env.clone();
                    collect_stmt_return_types(alt, &mut alt_env, types, saw_non_json);
                }
            }
            Statement::TryStatement(ts) => {
                let mut try_env = env.clone();
                collect_stmts_return_types(&ts.block.body, &mut try_env, types, saw_non_json);
                if let Some(handler) = &ts.handler {
                    let mut catch_env = env.clone();
                    collect_stmts_return_types(
                        &handler.body.body,
                        &mut catch_env,
                        types,
                        saw_non_json,
                    );
                }
            }
            _ => {}
        }
    }
}

fn collect_stmt_return_types(
    stmt: &Statement<'_>,
    env: &mut LocalTypeEnv,
    types: &mut BTreeSet<String>,
    saw_non_json: &mut bool,
) {
    match stmt {
        Statement::ReturnStatement(ret) => {
            if let Some(arg) = &ret.argument {
                collect_return_expr_type(arg, env, types, saw_non_json);
            }
        }
        Statement::BlockStatement(b) => {
            collect_stmts_return_types(&b.body, env, types, saw_non_json);
        }
        Statement::IfStatement(ifs) => {
            let mut then_env = env.clone();
            collect_stmt_return_types(&ifs.consequent, &mut then_env, types, saw_non_json);
            if let Some(alt) = &ifs.alternate {
                let mut alt_env = env.clone();
                collect_stmt_return_types(alt, &mut alt_env, types, saw_non_json);
            }
        }
        _ => {}
    }
}

fn collect_return_expr_type(
    expr: &Expression<'_>,
    env: &LocalTypeEnv,
    types: &mut BTreeSet<String>,
    saw_non_json: &mut bool,
) {
    let expr = unwrap_parens(expr);
    if let Expression::CallExpression(call) = expr {
        if is_ctx_json_call(call) {
            if let Some(first) = call.arguments.first().and_then(Argument::as_expression) {
                types.insert(infer_js_expr_ts_type(first, env));
                return;
            }
        }
        if let Expression::Identifier(id) = unwrap_parens(&call.callee) {
            if id.name == "__pyris_dh_resp" && call.arguments.len() >= 2 {
                if let Some(val_arg) = call.arguments[1].as_expression() {
                    types.insert(infer_js_expr_ts_type(val_arg, env));
                    return;
                }
            }
        }
    }
    *saw_non_json = true;
}

fn is_ctx_json_call(call: &CallExpression<'_>) -> bool {
    match &call.callee {
        Expression::StaticMemberExpression(m) => m.property.name == "json",
        _ => false,
    }
}

pub(super) fn infer_expr_type_with_fields(
    expr: &Expression<'_>,
    env: &LocalTypeEnv,
) -> (String, Option<BTreeMap<String, (String, bool)>>) {
    let expr = unwrap_parens(expr);
    match expr {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if name == "undefined" {
                return ("undefined".to_string(), None);
            }
            let ty = env
                .vars
                .get(name)
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            let fields = env.obj_fields.get(name).cloned();
            (ty, fields)
        }
        Expression::ObjectExpression(obj) => {
            let mut fields_map = BTreeMap::new();
            let mut ordered_fields: Vec<(String, String, bool)> = Vec::new();
            for prop in &obj.properties {
                match prop {
                    ObjectPropertyKind::ObjectProperty(p) => {
                        let Some(raw_key) = extract_static_prop_name(&p.key) else {
                            return ("Record<string, unknown>".to_string(), None);
                        };
                        let val_ty = infer_js_expr_ts_type(&p.value, env);
                        if let Some(existing) =
                            ordered_fields.iter_mut().find(|(k, _, _)| k == &raw_key)
                        {
                            existing.1 = val_ty.clone();
                            existing.2 = false;
                        } else {
                            ordered_fields.push((raw_key.clone(), val_ty.clone(), false));
                        }
                        fields_map.insert(raw_key, (val_ty, false));
                    }
                    ObjectPropertyKind::SpreadProperty(sp) => {
                        let (_, spread_fields) = infer_expr_type_with_fields(&sp.argument, env);
                        let Some(sf) = spread_fields else {
                            return ("Record<string, unknown>".to_string(), None);
                        };
                        for (k, (vty, opt)) in sf {
                            if let Some(existing) =
                                ordered_fields.iter_mut().find(|(ek, _, _)| ek == &k)
                            {
                                existing.1 = vty.clone();
                                existing.2 = opt;
                            } else {
                                ordered_fields.push((k.clone(), vty.clone(), opt));
                            }
                            fields_map.insert(k, (vty, opt));
                        }
                    }
                    ObjectPropertyKind::MethodProperty(_) => {
                        return ("Record<string, unknown>".to_string(), None);
                    }
                }
            }
            if ordered_fields.is_empty() {
                ("Record<string, never>".to_string(), Some(fields_map))
            } else {
                let parts: Vec<String> = ordered_fields
                    .iter()
                    .map(|(k, ty, opt)| {
                        let fk = format_prop_key(k);
                        if *opt {
                            format!("{fk}?: {ty}")
                        } else {
                            format!("{fk}: {ty}")
                        }
                    })
                    .collect();
                (format!("{{ {} }}", parts.join("; ")), Some(fields_map))
            }
        }
        Expression::StaticMemberExpression(m) => {
            if let Expression::Identifier(id) = unwrap_parens(&m.object) {
                if id.name.as_str() == "__pyris_dh_input" {
                    if let Some(vt) = env.valid_targets.get(m.property.name.as_str()) {
                        return (vt.output_ts.clone(), vt.output_fields.clone());
                    }
                }
            }
            (infer_js_expr_ts_type(expr, env), None)
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(m) = &call.callee {
                if m.property.name == "valid" && call.arguments.len() == 1 {
                    if let Some(Expression::StringLiteral(s)) =
                        call.arguments[0].as_expression().map(unwrap_parens)
                    {
                        if let Some(target) = s.value.as_str() {
                            if let Some(vt) = env.valid_targets.get(target) {
                                return (vt.output_ts.clone(), vt.output_fields.clone());
                            }
                        }
                    }
                }
            }
            (infer_js_expr_ts_type(expr, env), None)
        }
        _ => (infer_js_expr_ts_type(expr, env), None),
    }
}

pub(super) fn infer_js_expr_ts_type(expr: &Expression<'_>, env: &LocalTypeEnv) -> String {
    match unwrap_parens(expr) {
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => "string".to_string(),
        Expression::NumericLiteral(_) => "number".to_string(),
        Expression::BooleanLiteral(_) => "boolean".to_string(),
        Expression::NullLiteral(_) => "null".to_string(),
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if name == "undefined" {
                "undefined".to_string()
            } else {
                env.vars
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string())
            }
        }
        Expression::StaticMemberExpression(m) => {
            let (_, fields_opt) = infer_expr_type_with_fields(&m.object, env);
            if let Some(fields) = fields_opt {
                if let Some((fty, opt)) = fields.get(m.property.name.as_str()) {
                    return if *opt {
                        format!("{fty} | undefined")
                    } else {
                        fty.clone()
                    };
                }
            }
            let obj_ty = infer_js_expr_ts_type(&m.object, env);
            if (obj_ty == "string" || obj_ty.ends_with("[]")) && m.property.name == "length" {
                return "number".to_string();
            }
            "unknown".to_string()
        }
        Expression::ComputedMemberExpression(cm) => {
            if let Expression::StringLiteral(s) = unwrap_parens(&cm.expression) {
                if let Some(key) = s.value.as_str() {
                    let (_, fields_opt) = infer_expr_type_with_fields(&cm.object, env);
                    if let Some(fields) = fields_opt {
                        if let Some((fty, opt)) = fields.get(key) {
                            return if *opt {
                                format!("{fty} | undefined")
                            } else {
                                fty.clone()
                            };
                        }
                    }
                }
            }
            "unknown".to_string()
        }
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::LogicalNot => "boolean".to_string(),
            UnaryOperator::UnaryPlus | UnaryOperator::UnaryNegation | UnaryOperator::BitwiseNot => {
                "number".to_string()
            }
            UnaryOperator::Typeof => "string".to_string(),
            UnaryOperator::Void => "undefined".to_string(),
            _ => "unknown".to_string(),
        },
        Expression::BinaryExpression(b) => match b.operator {
            BinaryOperator::Equality
            | BinaryOperator::Inequality
            | BinaryOperator::StrictEquality
            | BinaryOperator::StrictInequality
            | BinaryOperator::LessThan
            | BinaryOperator::LessEqualThan
            | BinaryOperator::GreaterThan
            | BinaryOperator::GreaterEqualThan
            | BinaryOperator::In
            | BinaryOperator::Instanceof => "boolean".to_string(),
            BinaryOperator::Subtraction
            | BinaryOperator::Multiplication
            | BinaryOperator::Division
            | BinaryOperator::Remainder
            | BinaryOperator::Exponential => "number".to_string(),
            BinaryOperator::Addition => {
                let lt = infer_js_expr_ts_type(&b.left, env);
                let rt = infer_js_expr_ts_type(&b.right, env);
                if lt == "string" || rt == "string" {
                    "string".to_string()
                } else if lt == "number" && rt == "number" {
                    "number".to_string()
                } else {
                    "unknown".to_string()
                }
            }
            _ => "unknown".to_string(),
        },
        Expression::LogicalExpression(le) => {
            let lt = infer_js_expr_ts_type(&le.left, env);
            let rt = infer_js_expr_ts_type(&le.right, env);
            match le.operator {
                LogicalOperator::Coalesce => {
                    let non_null_left = lt
                        .replace(" | undefined", "")
                        .replace("undefined | ", "")
                        .replace(" | null", "")
                        .replace("null | ", "");
                    if non_null_left == "undefined" || non_null_left == "null" {
                        rt
                    } else if non_null_left == rt {
                        rt
                    } else if non_null_left == "unknown" || rt == "unknown" {
                        "unknown".to_string()
                    } else {
                        format!("{non_null_left} | {rt}")
                    }
                }
                LogicalOperator::Or => {
                    if lt == rt {
                        lt
                    } else if lt == "string | undefined" && rt == "string" {
                        "string".to_string()
                    } else {
                        "unknown".to_string()
                    }
                }
                LogicalOperator::And => rt,
            }
        }
        Expression::ConditionalExpression(ce) => {
            let ct = infer_js_expr_ts_type(&ce.consequent, env);
            let at = infer_js_expr_ts_type(&ce.alternate, env);
            if ct == at {
                ct
            } else if ct == "unknown" || at == "unknown" {
                "unknown".to_string()
            } else {
                format!("{ct} | {at}")
            }
        }
        Expression::ArrayExpression(arr) => {
            let mut elem_types = BTreeSet::new();
            for el in &arr.elements {
                match el.as_expression() {
                    Some(e) => {
                        elem_types.insert(infer_js_expr_ts_type(e, env));
                    }
                    None => {
                        elem_types.insert("unknown".to_string());
                    }
                }
            }
            if elem_types.is_empty() {
                "unknown[]".to_string()
            } else if elem_types.len() == 1 {
                let single = elem_types.into_iter().next().unwrap();
                if single.contains(' ') {
                    format!("({single})[]")
                } else {
                    format!("{single}[]")
                }
            } else {
                let joined = elem_types.into_iter().collect::<Vec<_>>().join(" | ");
                format!("({joined})[]")
            }
        }
        Expression::ObjectExpression(_) => infer_expr_type_with_fields(expr, env).0,
        Expression::CallExpression(call) => {
            if let Expression::Identifier(fn_id) = &call.callee {
                match fn_id.name.as_str() {
                    "Number" | "parseInt" | "parseFloat" => return "number".to_string(),
                    "String" => return "string".to_string(),
                    "Boolean" => return "boolean".to_string(),
                    _ => {}
                }
            }
            if let Expression::StaticMemberExpression(m) = &call.callee {
                if m.property.name == "param" && call.arguments.len() == 1 {
                    return "string".to_string();
                }
                if m.property.name == "query" && call.arguments.len() == 1 {
                    return "string | undefined".to_string();
                }
                if m.property.name == "queries" && call.arguments.len() == 1 {
                    return "string[] | undefined".to_string();
                }
                if m.property.name == "header" && call.arguments.len() == 1 {
                    return "string | undefined".to_string();
                }
                if m.property.name == "valid" && call.arguments.len() == 1 {
                    if let Some(Expression::StringLiteral(s)) =
                        call.arguments[0].as_expression().map(unwrap_parens)
                    {
                        if let Some(target) = s.value.as_str() {
                            if let Some(vt) = env.valid_targets.get(target) {
                                return vt.output_ts.clone();
                            }
                        }
                    }
                }
                let recv_ty = infer_js_expr_ts_type(&m.object, env);
                if recv_ty == "string"
                    && matches!(
                        m.property.name.as_str(),
                        "trim"
                            | "trimStart"
                            | "trimEnd"
                            | "toLowerCase"
                            | "toUpperCase"
                            | "slice"
                            | "substring"
                            | "replace"
                            | "replaceAll"
                    )
                {
                    return "string".to_string();
                }
                if recv_ty == "number" && m.property.name == "toFixed" {
                    return "string".to_string();
                }
            }
            "unknown".to_string()
        }
        _ => "unknown".to_string(),
    }
}
