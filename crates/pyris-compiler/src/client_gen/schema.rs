//! Zod v4 & `hono/validator` input/output schema lowering for `pyris client`.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, ArrowFunctionBody, BinaryOperator, BindingPattern,
    Expression, LogicalOperator, ObjectPropertyKind, PropertyKey, Statement, UnaryOperator,
};
use oxc_parser::Parser;
use oxc_span::SourceType;

use super::type_infer::{
    infer_expr_type_with_fields, infer_js_expr_ts_type, record_var_decl_types, unwrap_parens,
    LocalTypeEnv,
};
use super::{format_prop_key, ValidatedTargetType, ValidatorBindings};

pub(super) fn lower_schema_source(schema_src: &str, bindings: &ValidatorBindings) -> Option<ValidatedTargetType> {
    let wrapped = format!("({schema_src});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(es) = &parsed.program.body[0] else {
        return None;
    };
    let mut visited = HashSet::new();
    let zod_ty = lower_zod_expr(unwrap_parens(&es.expression), bindings, &mut visited)?;
    Some(ValidatedTargetType {
        input_ts: zod_ty.input_ts,
        output_ts: zod_ty.output_ts,
        output_fields: zod_ty.output_fields,
        has_required_input: zod_ty.has_required_input,
    })
}

#[derive(Debug, Clone)]
pub(super) struct LoweredZod {
    pub(super) input_ts: String,
    pub(super) output_ts: String,
    in_optional: bool,
    out_optional: bool,
    pub(super) has_required_input: bool,
    input_fields: Option<BTreeMap<String, (String, bool)>>,
    pub(super) output_fields: Option<BTreeMap<String, (String, bool)>>,
}

impl LoweredZod {
    fn simple(in_ts: impl Into<String>, out_ts: impl Into<String>) -> Self {
        Self {
            input_ts: in_ts.into(),
            output_ts: out_ts.into(),
            in_optional: false,
            out_optional: false,
            has_required_input: true,
            input_fields: None,
            output_fields: None,
        }
    }
}

fn append_null_union(ts: &str) -> String {
    if ts == "unknown" || ts == "any" || ts.ends_with("| null") {
        ts.to_string()
    } else {
        format!("{ts} | null")
    }
}

pub(super) fn format_array_ts(elem: &str) -> String {
    if elem.contains(" | ") || elem.contains(" & ") {
        format!("({elem})[]")
    } else {
        format!("{elem}[]")
    }
}

pub(super) fn format_object_fields_ts(fields: &BTreeMap<String, (String, bool)>) -> String {
    if fields.is_empty() {
        return "Record<string, never>".to_string();
    }
    let parts: Vec<String> = fields
        .iter()
        .map(|(k, (ty, opt))| {
            let key = format_prop_key(k);
            if *opt {
                format!("{key}?: {ty}")
            } else {
                format!("{key}: {ty}")
            }
        })
        .collect();
    format!("{{ {} }}", parts.join("; "))
}

pub(super) fn lower_zod_expr(
    expr: &Expression<'_>,
    bindings: &ValidatorBindings,
    visited: &mut HashSet<String>,
) -> Option<LoweredZod> {
    let expr = unwrap_parens(expr);
    if let Expression::Identifier(id) = expr {
        let name = id.name.as_str();
        if visited.contains(name) {
            return None;
        }
        let def_src = bindings.schema_defs.get(name)?;
        visited.insert(name.to_string());
        let wrapped = format!("({def_src});");
        let alloc = Allocator::default();
        let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
        let res = if parsed.diagnostics.is_empty() && parsed.program.body.len() == 1 {
            if let Statement::ExpressionStatement(es) = &parsed.program.body[0] {
                lower_zod_expr(&es.expression, bindings, visited)
            } else {
                None
            }
        } else {
            None
        };
        visited.remove(name);
        return res;
    }

    let Expression::CallExpression(call) = expr else {
        return None;
    };
    let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee) else {
        return None;
    };
    let method = mem.property.name.as_str();
    let recv = unwrap_parens(&mem.object);

    // 1. `z.coerce.<prim>()`
    if let Expression::StaticMemberExpression(inner_mem) = recv {
        if let Expression::Identifier(z_id) = unwrap_parens(&inner_mem.object) {
            if bindings.zod_namespaces.contains(z_id.name.as_str())
                && inner_mem.property.name == "coerce"
            {
                return match method {
                    "number" | "int" | "float32" | "float64" => {
                        Some(LoweredZod::simple("number | string", "number"))
                    }
                    "boolean" => Some(LoweredZod::simple("boolean | string | number", "boolean")),
                    "string" => Some(LoweredZod::simple("string | number | boolean", "string")),
                    "bigint" => Some(LoweredZod::simple("bigint | number | string", "bigint")),
                    _ => None,
                };
            }
            if bindings.zod_namespaces.contains(z_id.name.as_str())
                && inner_mem.property.name == "iso"
            {
                return Some(LoweredZod::simple("string", "string"));
            }
        }
    }

    // 2. Root `z.<builder>(...)` calls
    if let Expression::Identifier(z_id) = recv {
        if bindings.zod_namespaces.contains(z_id.name.as_str()) {
            return match method {
                "string" | "email" | "url" | "uuid" | "guid" | "cuid" | "cuid2" | "ulid"
                | "nanoid" | "ipv4" | "ipv6" | "cidrv4" | "cidrv6" | "base64" | "base64url"
                | "jwt" | "emoji" | "e164" => Some(LoweredZod::simple("string", "string")),
                "number" | "int" | "int32" | "uint32" | "float32" | "float64" => {
                    Some(LoweredZod::simple("number", "number"))
                }
                "boolean" => Some(LoweredZod::simple("boolean", "boolean")),
                "bigint" => Some(LoweredZod::simple("bigint", "bigint")),
                "null" => Some(LoweredZod::simple("null", "null")),
                "undefined" => {
                    let mut z = LoweredZod::simple("undefined", "undefined");
                    z.in_optional = true;
                    z.out_optional = true;
                    z.has_required_input = false;
                    Some(z)
                }
                "any" => {
                    let mut z = LoweredZod::simple("any", "any");
                    z.in_optional = true;
                    z.has_required_input = false;
                    Some(z)
                }
                "unknown" => {
                    let mut z = LoweredZod::simple("unknown", "unknown");
                    z.in_optional = true;
                    z.has_required_input = false;
                    Some(z)
                }
                "literal" => {
                    let arg = call.arguments.first()?.as_expression()?;
                    let lit = lower_zod_literal_arg(arg)?;
                    Some(LoweredZod::simple(lit.clone(), lit))
                }
                "enum" => {
                    let arg = call.arguments.first()?.as_expression()?;
                    let Expression::ArrayExpression(arr) = unwrap_parens(arg) else {
                        return None;
                    };
                    let mut vals = Vec::new();
                    for el in &arr.elements {
                        let ArrayExpressionElement::StringLiteral(s) = el else {
                            return None;
                        };
                        vals.push(format!("{:?}", s.value.as_str()?));
                    }
                    if vals.is_empty() {
                        return None;
                    }
                    let joined = vals.join(" | ");
                    Some(LoweredZod::simple(joined.clone(), joined))
                }
                "array" => {
                    let arg = call.arguments.first()?.as_expression()?;
                    let inner = lower_zod_expr(arg, bindings, visited)?;
                    Some(LoweredZod::simple(
                        format_array_ts(&inner.input_ts),
                        format_array_ts(&inner.output_ts),
                    ))
                }
                "record" => {
                    let (k_ty, v_ty) = if call.arguments.len() >= 2 {
                        let k = lower_zod_expr(
                            call.arguments[0].as_expression()?,
                            bindings,
                            visited,
                        )?;
                        let v = lower_zod_expr(
                            call.arguments[1].as_expression()?,
                            bindings,
                            visited,
                        )?;
                        (k, v)
                    } else if call.arguments.len() == 1 {
                        let v = lower_zod_expr(
                            call.arguments[0].as_expression()?,
                            bindings,
                            visited,
                        )?;
                        (LoweredZod::simple("string", "string"), v)
                    } else {
                        return None;
                    };
                    Some(LoweredZod::simple(
                        format!("Record<{}, {}>", k_ty.input_ts, v_ty.input_ts),
                        format!("Record<{}, {}>", k_ty.output_ts, v_ty.output_ts),
                    ))
                }
                "tuple" => {
                    let arg = call.arguments.first()?.as_expression()?;
                    let Expression::ArrayExpression(arr) = unwrap_parens(arg) else {
                        return None;
                    };
                    let mut ins = Vec::with_capacity(arr.elements.len());
                    let mut outs = Vec::with_capacity(arr.elements.len());
                    for el in &arr.elements {
                        let e = el.as_expression()?;
                        let item = lower_zod_expr(e, bindings, visited)?;
                        ins.push(item.input_ts);
                        outs.push(item.output_ts);
                    }
                    Some(LoweredZod::simple(
                        format!("[{}]", ins.join(", ")),
                        format!("[{}]", outs.join(", ")),
                    ))
                }
                "union" | "discriminatedUnion" => {
                    let arr_arg = if method == "discriminatedUnion" {
                        call.arguments.get(1)?.as_expression()?
                    } else {
                        call.arguments.first()?.as_expression()?
                    };
                    let Expression::ArrayExpression(arr) = unwrap_parens(arr_arg) else {
                        return None;
                    };
                    let mut ins = Vec::new();
                    let mut outs = Vec::new();
                    let mut all_req = true;
                    for el in &arr.elements {
                        let item = lower_zod_expr(el.as_expression()?, bindings, visited)?;
                        all_req &= item.has_required_input && !item.in_optional;
                        ins.push(item.input_ts);
                        outs.push(item.output_ts);
                    }
                    if ins.is_empty() {
                        return None;
                    }
                    let mut res = LoweredZod::simple(ins.join(" | "), outs.join(" | "));
                    res.has_required_input = all_req;
                    Some(res)
                }
                "intersection" => {
                    if call.arguments.len() < 2 {
                        return None;
                    }
                    let a = lower_zod_expr(call.arguments[0].as_expression()?, bindings, visited)?;
                    let b = lower_zod_expr(call.arguments[1].as_expression()?, bindings, visited)?;
                    let mut res = LoweredZod::simple(
                        format!("{} & {}", a.input_ts, b.input_ts),
                        format!("{} & {}", a.output_ts, b.output_ts),
                    );
                    res.has_required_input = a.has_required_input || b.has_required_input;
                    Some(res)
                }
                "object" | "strictObject" | "looseObject" => {
                    let mut in_fields = BTreeMap::new();
                    let mut out_fields = BTreeMap::new();
                    if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression) {
                        let Expression::ObjectExpression(obj) = unwrap_parens(arg0) else {
                            return None;
                        };
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                return None;
                            };
                            let key = extract_static_prop_name(&p.key)?;
                            let field_z = lower_zod_expr(&p.value, bindings, visited)?;
                            in_fields.insert(
                                key.clone(),
                                (field_z.input_ts, field_z.in_optional),
                            );
                            out_fields
                                .insert(key, (field_z.output_ts, field_z.out_optional));
                        }
                    }
                    let has_req = in_fields.values().any(|(_, opt)| !*opt);
                    let in_ts = format_object_fields_ts(&in_fields);
                    let out_ts = format_object_fields_ts(&out_fields);
                    Some(LoweredZod {
                        input_ts: in_ts,
                        output_ts: out_ts,
                        in_optional: false,
                        out_optional: false,
                        has_required_input: has_req,
                        input_fields: Some(in_fields),
                        output_fields: Some(out_fields),
                    })
                }
                _ => None,
            };
        }
    }

    // 3. Chained schema methods (`schema.optional()`, `schema.default(...)`, `schema.min(...)`, etc.)
    let mut base = lower_zod_expr(recv, bindings, visited)?;
    match method {
        "optional" | "exactOptional" => {
            base.in_optional = true;
            base.out_optional = true;
            base.has_required_input = false;
            Some(base)
        }
        "default" | "prefault" | "catch" => {
            base.in_optional = true;
            base.out_optional = false;
            base.has_required_input = false;
            Some(base)
        }
        "nullable" => {
            base.input_ts = append_null_union(&base.input_ts);
            base.output_ts = append_null_union(&base.output_ts);
            base.input_fields = None;
            base.output_fields = None;
            Some(base)
        }
        "nullish" => {
            base.in_optional = true;
            base.out_optional = true;
            base.has_required_input = false;
            base.input_ts = append_null_union(&base.input_ts);
            base.output_ts = append_null_union(&base.output_ts);
            base.input_fields = None;
            base.output_fields = None;
            Some(base)
        }
        "array" => Some(LoweredZod::simple(
            format_array_ts(&base.input_ts),
            format_array_ts(&base.output_ts),
        )),
        "or" => {
            let rhs = lower_zod_expr(call.arguments.first()?.as_expression()?, bindings, visited)?;
            let mut res = LoweredZod::simple(
                format!("{} | {}", base.input_ts, rhs.input_ts),
                format!("{} | {}", base.output_ts, rhs.output_ts),
            );
            res.has_required_input =
                (base.has_required_input && !base.in_optional) && (rhs.has_required_input && !rhs.in_optional);
            Some(res)
        }
        "and" => {
            let rhs = lower_zod_expr(call.arguments.first()?.as_expression()?, bindings, visited)?;
            let mut res = LoweredZod::simple(
                format!("{} & {}", base.input_ts, rhs.input_ts),
                format!("{} & {}", base.output_ts, rhs.output_ts),
            );
            res.has_required_input = base.has_required_input || rhs.has_required_input;
            Some(res)
        }
        "partial" => {
            if let (Some(mut inf), Some(mut outf)) =
                (base.input_fields.take(), base.output_fields.take())
            {
                for (_, opt) in inf.values_mut() {
                    *opt = true;
                }
                for (_, opt) in outf.values_mut() {
                    *opt = true;
                }
                base.input_ts = format_object_fields_ts(&inf);
                base.output_ts = format_object_fields_ts(&outf);
                base.has_required_input = false;
                base.input_fields = Some(inf);
                base.output_fields = Some(outf);
            }
            Some(base)
        }
        "required" => {
            if let (Some(mut inf), Some(mut outf)) =
                (base.input_fields.take(), base.output_fields.take())
            {
                for (_, opt) in inf.values_mut() {
                    *opt = false;
                }
                for (_, opt) in outf.values_mut() {
                    *opt = false;
                }
                base.has_required_input = !inf.is_empty();
                base.input_ts = format_object_fields_ts(&inf);
                base.output_ts = format_object_fields_ts(&outf);
                base.input_fields = Some(inf);
                base.output_fields = Some(outf);
            }
            Some(base)
        }
        "extend" => {
            if let (Some(mut inf), Some(mut outf), Some(arg0)) = (
                base.input_fields.clone(),
                base.output_fields.clone(),
                call.arguments.first().and_then(Argument::as_expression),
            ) {
                if let Expression::ObjectExpression(obj) = unwrap_parens(arg0) {
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = extract_static_prop_name(&p.key)?;
                        let fz = lower_zod_expr(&p.value, bindings, visited)?;
                        inf.insert(key.clone(), (fz.input_ts, fz.in_optional));
                        outf.insert(key, (fz.output_ts, fz.out_optional));
                    }
                    base.has_required_input = inf.values().any(|(_, opt)| !*opt);
                    base.input_ts = format_object_fields_ts(&inf);
                    base.output_ts = format_object_fields_ts(&outf);
                    base.input_fields = Some(inf);
                    base.output_fields = Some(outf);
                }
            }
            Some(base)
        }
        "merge" => {
            if let (Some(mut inf), Some(mut outf), Some(arg0)) = (
                base.input_fields.clone(),
                base.output_fields.clone(),
                call.arguments.first().and_then(Argument::as_expression),
            ) {
                let other = lower_zod_expr(arg0, bindings, visited)?;
                if let (Some(oin), Some(oout)) = (other.input_fields, other.output_fields) {
                    inf.extend(oin);
                    outf.extend(oout);
                    base.has_required_input = inf.values().any(|(_, opt)| !*opt);
                    base.input_ts = format_object_fields_ts(&inf);
                    base.output_ts = format_object_fields_ts(&outf);
                    base.input_fields = Some(inf);
                    base.output_fields = Some(outf);
                }
            }
            Some(base)
        }
        "pick" | "omit" => {
            if let (Some(mut inf), Some(mut outf), Some(arg0)) = (
                base.input_fields.clone(),
                base.output_fields.clone(),
                call.arguments.first().and_then(Argument::as_expression),
            ) {
                if let Expression::ObjectExpression(mask_obj) = unwrap_parens(arg0) {
                    let mut keys = HashSet::new();
                    for prop in &mask_obj.properties {
                        if let ObjectPropertyKind::ObjectProperty(p) = prop {
                            if let Some(k) = extract_static_prop_name(&p.key) {
                                if !matches!(&p.value, Expression::BooleanLiteral(b) if !b.value) {
                                    keys.insert(k);
                                }
                            }
                        }
                    }
                    if method == "pick" {
                        inf.retain(|k, _| keys.contains(k));
                        outf.retain(|k, _| keys.contains(k));
                    } else {
                        inf.retain(|k, _| !keys.contains(k));
                        outf.retain(|k, _| !keys.contains(k));
                    }
                    base.has_required_input = inf.values().any(|(_, opt)| !*opt);
                    base.input_ts = format_object_fields_ts(&inf);
                    base.output_ts = format_object_fields_ts(&outf);
                    base.input_fields = Some(inf);
                    base.output_fields = Some(outf);
                }
            }
            Some(base)
        }
        "transform" | "pipe" => {
            // Input type remains `base`, while output comes from transform/target if inferable
            if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression) {
                if method == "pipe" {
                    if let Some(piped) = lower_zod_expr(arg0, bindings, visited) {
                        base.output_ts = piped.output_ts;
                        base.output_fields = piped.output_fields;
                        return Some(base);
                    }
                } else if let Some((out_ts, out_fields)) = infer_fn_output_type(arg0) {
                    base.output_ts = out_ts;
                    base.output_fields = out_fields;
                    return Some(base);
                }
            }
            base.output_ts = "unknown".to_string();
            base.output_fields = None;
            Some(base)
        }
        // Refinement & metadata modifiers preserve both input and output types
        "min" | "max" | "length" | "nonempty" | "email" | "url" | "uuid" | "guid" | "cuid"
        | "cuid2" | "ulid" | "nanoid" | "regex" | "includes" | "startsWith" | "endsWith"
        | "trim" | "toLowerCase" | "toUpperCase" | "normalize" | "int" | "positive"
        | "nonnegative" | "negative" | "nonpositive" | "multipleOf" | "step" | "gt" | "gte"
        | "lt" | "lte" | "finite" | "safe" | "strict" | "passthrough" | "strip" | "readonly"
        | "refine" | "superRefine" | "check" | "describe" | "meta" | "brand" => Some(base),
        _ => Some(base),
    }
}

fn lower_zod_literal_arg(expr: &Expression<'_>) -> Option<String> {
    match unwrap_parens(expr) {
        Expression::StringLiteral(s) => Some(format!("{:?}", s.value.as_str()?)),
        Expression::NumericLiteral(n) => Some(n.raw.as_ref().map(|r| r.as_str().to_string()).unwrap_or_else(|| n.value.to_string())),
        Expression::BooleanLiteral(b) => Some(b.value.to_string()),
        Expression::NullLiteral(_) => Some("null".to_string()),
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            if let Expression::NumericLiteral(n) = unwrap_parens(&u.argument) {
                Some(format!("-{}", n.value))
            } else {
                None
            }
        }
        Expression::ArrayExpression(arr) => {
            let mut parts = Vec::new();
            for el in &arr.elements {
                parts.push(lower_zod_literal_arg(el.as_expression()?)?);
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" | "))
            }
        }
        _ => None,
    }
}

pub(super) fn infer_inline_validator_source(target: &str, src: &str) -> Option<ValidatedTargetType> {
    let wrapped = format!("({src});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::ts()).parse();
    if !parsed.diagnostics.is_empty() {
        return None;
    }
    let Statement::ExpressionStatement(es) = parsed.program.body.first()? else {
        return None;
    };
    infer_hono_validator_fn(target, &es.expression)
}

pub(super) fn infer_response_transformer_type(resp_fn_src: &str, inner_ty: &str) -> Option<String> {
    let wrapped = format!("({resp_fn_src});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::ts()).parse();
    if !parsed.diagnostics.is_empty() {
        return None;
    }
    let Statement::ExpressionStatement(es) = parsed.program.body.first()? else {
        return None;
    };
    let expr = unwrap_parens(&es.expression);
    let (params, expr_body, stmts_body) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(eb) = arrow.body.as_expression() {
                (&arrow.params, Some(eb), None)
            } else if let ArrowFunctionBody::FunctionBody(fb) = &arrow.body {
                (&arrow.params, None, Some(fb.statements.as_slice()))
            } else {
                return None;
            }
        }
        Expression::FunctionExpression(func) => {
            let fb = func.body.as_ref()?;
            (&func.params, None, Some(fb.statements.as_slice()))
        }
        _ => return None,
    };
    let mut env = LocalTypeEnv::default();
    if let Some(p0) = params.items.first() {
        if let BindingPattern::BindingIdentifier(id) = &p0.pattern {
            env.vars.insert(id.name.as_str().to_string(), inner_ty.to_string());
        }
    }
    if let Some(eb) = expr_body {
        return Some(infer_js_expr_ts_type(eb, &env));
    }
    if let Some(stmts) = stmts_body {
        let mut out = BTreeSet::new();
        for stmt in stmts {
            match stmt {
                Statement::VariableDeclaration(vd) => record_var_decl_types(vd, &mut env),
                Statement::ReturnStatement(ret) => {
                    if let Some(arg) = &ret.argument {
                        out.insert(infer_js_expr_ts_type(arg, &env));
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            return Some(out.into_iter().collect::<Vec<_>>().join(" | "));
        }
    }
    None
}

pub(super) fn infer_hono_validator_fn(target: &str, fn_expr: &Expression<'_>) -> Option<ValidatedTargetType> {
    let fn_expr = unwrap_parens(fn_expr);
    let (params, expr_body, stmts_body) = match fn_expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(eb) = arrow.body.as_expression() {
                (&arrow.params, Some(eb), None)
            } else if let ArrowFunctionBody::FunctionBody(fb) = &arrow.body {
                (&arrow.params, None, Some(fb.statements.as_slice()))
            } else {
                return None;
            }
        }
        Expression::FunctionExpression(func) => {
            let fb = func.body.as_ref()?;
            (&func.params, None, Some(fb.statements.as_slice()))
        }
        _ => return None,
    };

    let val_param = params.items.first().and_then(|p| match &p.pattern {
        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
        _ => None,
    });
    let c_param = params.items.get(1).and_then(|p| match &p.pattern {
        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
        _ => None,
    });

    let (output_ts, output_fields) = infer_validator_return_shape(expr_body, stmts_body, c_param);

    // Infer input keys accessed on `value` (e.g. `value.q`, `value["page"]`, or `const { title } = value`)
    let mut accessed_keys: BTreeMap<String, bool> = BTreeMap::new();
    if let Some(vp) = val_param {
        if let Some(p0) = params.items.first() {
            let _ = p0;
        }
        if let Some(eb) = expr_body {
            collect_accessed_keys_in_expr(eb, vp, &mut accessed_keys);
        }
        if let Some(stmts) = stmts_body {
            collect_accessed_keys_in_stmts(stmts, vp, &mut accessed_keys);
        }
    } else if let Some(p0) = params.items.first() {
        if let BindingPattern::ObjectPattern(obj_pat) = &p0.pattern {
            for prop in &obj_pat.properties {
                if let Some(k) = extract_static_prop_name(&prop.key) {
                    let has_default = matches!(prop.value, BindingPattern::AssignmentPattern(_));
                    accessed_keys.insert(k, has_default);
                }
            }
        }
    }

    let default_val_ty = match target {
        "query" => "string | number | boolean",
        "param" | "header" => "string",
        _ => "unknown",
    };

    let (input_ts, has_req) = if !accessed_keys.is_empty() {
        let mut in_fields = BTreeMap::new();
        for (k, has_default) in &accessed_keys {
            let field_ty = if target == "json" {
                output_fields
                    .as_ref()
                    .and_then(|of| of.get(k))
                    .map(|(ty, _)| ty.clone())
                    .unwrap_or_else(|| default_val_ty.to_string())
            } else {
                default_val_ty.to_string()
            };
            let out_opt = output_fields
                .as_ref()
                .and_then(|of| of.get(k))
                .map(|(_, opt)| *opt)
                .unwrap_or(false);
            in_fields.insert(k.clone(), (field_ty, *has_default || out_opt));
        }
        let req = in_fields.values().any(|(_, opt)| !*opt);
        (format_object_fields_ts(&in_fields), req)
    } else if let Some(of) = &output_fields {
        let mut in_fields = BTreeMap::new();
        for (k, (ty, opt)) in of {
            let fty = if target == "query" {
                "string | number | boolean".to_string()
            } else if target == "param" || target == "header" {
                "string".to_string()
            } else {
                ty.clone()
            };
            in_fields.insert(k.clone(), (fty, *opt));
        }
        let req = in_fields.values().any(|(_, opt)| !*opt);
        (format_object_fields_ts(&in_fields), req)
    } else {
        let fallback_in = match target {
            "query" => "PyrisQuery",
            "header" => "Record<string, string>",
            _ => "unknown",
        };
        (fallback_in.to_string(), false)
    };

    Some(ValidatedTargetType {
        input_ts,
        output_ts,
        output_fields,
        has_required_input: has_req,
    })
}

fn infer_fn_output_type(
    fn_expr: &Expression<'_>,
) -> Option<(String, Option<BTreeMap<String, (String, bool)>>)> {
    match unwrap_parens(fn_expr) {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(eb) = arrow.body.as_expression() {
                Some(infer_validator_return_shape(Some(eb), None, None))
            } else if let ArrowFunctionBody::FunctionBody(fb) = &arrow.body {
                Some(infer_validator_return_shape(
                    None,
                    Some(fb.statements.as_slice()),
                    None,
                ))
            } else {
                None
            }
        }
        Expression::FunctionExpression(func) => {
            let fb = func.body.as_ref()?;
            Some(infer_validator_return_shape(
                None,
                Some(fb.statements.as_slice()),
                None,
            ))
        }
        _ => None,
    }
}

fn infer_validator_return_shape(
    expr_body: Option<&Expression<'_>>,
    stmts_body: Option<&[Statement<'_>]>,
    c_param: Option<&str>,
) -> (String, Option<BTreeMap<String, (String, bool)>>) {
    let env = LocalTypeEnv::default();
    if let Some(eb) = expr_body {
        if is_error_response_expr(eb, c_param) {
            return ("unknown".to_string(), None);
        }
        return infer_expr_type_with_fields(eb, &env);
    }
    let Some(stmts) = stmts_body else {
        return ("unknown".to_string(), None);
    };
    let mut env = env;
    let mut types = BTreeSet::new();
    let mut last_fields: Option<BTreeMap<String, (String, bool)>> = None;
    let mut return_count = 0usize;
    collect_validator_returns(
        stmts,
        c_param,
        &mut env,
        &mut types,
        &mut last_fields,
        &mut return_count,
    );
    if types.is_empty() {
        ("unknown".to_string(), None)
    } else {
        let fields = if return_count == 1 { last_fields } else { None };
        (types.into_iter().collect::<Vec<_>>().join(" | "), fields)
    }
}

fn is_error_response_expr(expr: &Expression<'_>, c_param: Option<&str>) -> bool {
    match unwrap_parens(expr) {
        Expression::NewExpression(ne) => {
            matches!(&ne.callee, Expression::Identifier(id) if id.name == "Response")
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(m) = &call.callee {
                if let (Some(cp), Expression::Identifier(obj)) = (c_param, &m.object) {
                    if obj.name.as_str() == cp
                        && matches!(
                            m.property.name.as_str(),
                            "json" | "text" | "html" | "body" | "newResponse" | "redirect" | "notFound"
                        )
                    {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn collect_validator_returns(
    stmts: &[Statement<'_>],
    c_param: Option<&str>,
    env: &mut LocalTypeEnv,
    types: &mut BTreeSet<String>,
    last_fields: &mut Option<BTreeMap<String, (String, bool)>>,
    return_count: &mut usize,
) {
    for st in stmts {
        match st {
            Statement::VariableDeclaration(vd) => {
                record_var_decl_types(vd, env);
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    if !is_error_response_expr(arg, c_param) {
                        let (ty, fields) = infer_expr_type_with_fields(arg, env);
                        types.insert(ty);
                        *last_fields = fields;
                        *return_count += 1;
                    }
                }
            }
            Statement::IfStatement(ifs) => {
                // Narrow `typeof x !== "string"` / `!x` early-return guards for subsequent statements!
                if ifs.alternate.is_none() && stmt_always_exits(&ifs.consequent) {
                    apply_typeof_guard_narrowing(&ifs.test, env);
                }
                let mut branch_env = env.clone();
                collect_validator_returns(
                    std::slice::from_ref(&ifs.consequent),
                    c_param,
                    &mut branch_env,
                    types,
                    last_fields,
                    return_count,
                );
                if let Some(alt) = &ifs.alternate {
                    let mut alt_env = env.clone();
                    collect_validator_returns(
                        std::slice::from_ref(alt),
                        c_param,
                        &mut alt_env,
                        types,
                        last_fields,
                        return_count,
                    );
                }
            }
            Statement::BlockStatement(blk) => {
                collect_validator_returns(
                    &blk.body,
                    c_param,
                    env,
                    types,
                    last_fields,
                    return_count,
                );
            }
            _ => {}
        }
    }
}

fn stmt_always_exits(st: &Statement<'_>) -> bool {
    match st {
        Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => true,
        Statement::BlockStatement(b) => b.body.iter().any(stmt_always_exits),
        _ => false,
    }
}

fn apply_typeof_guard_narrowing(cond: &Expression<'_>, env: &mut LocalTypeEnv) {
    match unwrap_parens(cond) {
        Expression::LogicalExpression(le) if le.operator == LogicalOperator::Or => {
            apply_typeof_guard_narrowing(&le.left, env);
            apply_typeof_guard_narrowing(&le.right, env);
        }
        Expression::UnaryExpression(ue) if ue.operator == UnaryOperator::LogicalNot => {
            if let Expression::Identifier(id) = unwrap_parens(&ue.argument) {
                let name = id.name.as_str();
                if let Some(existing) = env.vars.get(name).cloned() {
                    let stripped = existing
                        .replace(" | undefined", "")
                        .replace("undefined | ", "");
                    env.vars.insert(name.to_string(), stripped);
                }
            }
        }
        Expression::BinaryExpression(be)
            if matches!(
                be.operator,
                BinaryOperator::StrictInequality | BinaryOperator::Inequality
            ) =>
        {
            if let (Expression::UnaryExpression(ue), Expression::StringLiteral(sl)) =
                (unwrap_parens(&be.left), unwrap_parens(&be.right))
            {
                if ue.operator == UnaryOperator::Typeof {
                    if let (Expression::Identifier(id), Some(prim)) =
                        (unwrap_parens(&ue.argument), sl.value.as_str())
                    {
                        if matches!(prim, "string" | "number" | "boolean") {
                            env.vars.insert(id.name.as_str().to_string(), prim.to_string());
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_accessed_keys_in_stmts(
    stmts: &[Statement<'_>],
    val_name: &str,
    keys: &mut BTreeMap<String, bool>,
) {
    for st in stmts {
        match st {
            Statement::VariableDeclaration(vd) => {
                for d in &vd.declarations {
                    if let Some(init) = &d.init {
                        if matches!(unwrap_parens(init), Expression::Identifier(id) if id.name.as_str() == val_name)
                        {
                            if let BindingPattern::ObjectPattern(obj_pat) = &d.id {
                                for prop in &obj_pat.properties {
                                    if let Some(k) = extract_static_prop_name(&prop.key) {
                                        let has_def = matches!(
                                            prop.value,
                                            BindingPattern::AssignmentPattern(_)
                                        );
                                        keys.entry(k).or_insert(has_def);
                                    }
                                }
                            }
                        }
                        collect_accessed_keys_in_expr(init, val_name, keys);
                    }
                }
            }
            Statement::ExpressionStatement(es) => {
                collect_accessed_keys_in_expr(&es.expression, val_name, keys);
            }
            Statement::ReturnStatement(rs) => {
                if let Some(arg) = &rs.argument {
                    collect_accessed_keys_in_expr(arg, val_name, keys);
                }
            }
            Statement::IfStatement(ifs) => {
                collect_accessed_keys_in_expr(&ifs.test, val_name, keys);
                collect_accessed_keys_in_stmts(std::slice::from_ref(&ifs.consequent), val_name, keys);
                if let Some(alt) = &ifs.alternate {
                    collect_accessed_keys_in_stmts(std::slice::from_ref(alt), val_name, keys);
                }
            }
            Statement::BlockStatement(b) => {
                collect_accessed_keys_in_stmts(&b.body, val_name, keys);
            }
            _ => {}
        }
    }
}

fn collect_accessed_keys_in_expr(
    expr: &Expression<'_>,
    val_name: &str,
    keys: &mut BTreeMap<String, bool>,
) {
    match unwrap_parens(expr) {
        Expression::StaticMemberExpression(m) => {
            if matches!(unwrap_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == val_name)
            {
                keys.entry(m.property.name.as_str().to_string()).or_insert(false);
            } else {
                collect_accessed_keys_in_expr(&m.object, val_name, keys);
            }
        }
        Expression::ComputedMemberExpression(cm) => {
            if matches!(unwrap_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == val_name)
            {
                if let Expression::StringLiteral(s) = unwrap_parens(&cm.expression) {
                    if let Some(k) = s.value.as_str() {
                        keys.entry(k.to_string()).or_insert(false);
                    }
                }
            } else {
                collect_accessed_keys_in_expr(&cm.object, val_name, keys);
                collect_accessed_keys_in_expr(&cm.expression, val_name, keys);
            }
        }
        Expression::CallExpression(c) => {
            collect_accessed_keys_in_expr(&c.callee, val_name, keys);
            for a in &c.arguments {
                if let Some(e) = a.as_expression() {
                    collect_accessed_keys_in_expr(e, val_name, keys);
                }
            }
        }
        Expression::BinaryExpression(b) => {
            collect_accessed_keys_in_expr(&b.left, val_name, keys);
            collect_accessed_keys_in_expr(&b.right, val_name, keys);
        }
        Expression::LogicalExpression(l) => {
            let is_fallback = matches!(l.operator, LogicalOperator::Coalesce | LogicalOperator::Or);
            if is_fallback {
                let mut sub = BTreeMap::new();
                collect_accessed_keys_in_expr(&l.left, val_name, &mut sub);
                for (k, _) in sub {
                    keys.insert(k, true);
                }
            } else {
                collect_accessed_keys_in_expr(&l.left, val_name, keys);
            }
            collect_accessed_keys_in_expr(&l.right, val_name, keys);
        }
        Expression::ConditionalExpression(ce) => {
            collect_accessed_keys_in_expr(&ce.test, val_name, keys);
            collect_accessed_keys_in_expr(&ce.consequent, val_name, keys);
            collect_accessed_keys_in_expr(&ce.alternate, val_name, keys);
        }
        Expression::UnaryExpression(u) => {
            collect_accessed_keys_in_expr(&u.argument, val_name, keys);
        }
        Expression::ObjectExpression(obj) => {
            for p in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(op) = p {
                    collect_accessed_keys_in_expr(&op.value, val_name, keys);
                }
            }
        }
        Expression::ArrayExpression(arr) => {
            for el in &arr.elements {
                if let Some(e) = el.as_expression() {
                    collect_accessed_keys_in_expr(e, val_name, keys);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn extract_static_prop_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
            s.value.as_str().map(|v| v.to_string())
        }
        _ => None,
    }
}

