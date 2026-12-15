//! Compile-time JSON pre-serialization and fast JSON string-template compilation.

use std::collections::HashSet;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

/// Compile-time JSON pre-serialization for constant JS object/array/primitive literals.
/// Eliminates runtime object allocation and `JSON.stringify()` calls on static JSON routes.
pub(super) fn try_pre_serialize_json_expr(expr_src: &str) -> Option<String> {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, ObjectPropertyKind, PropertyKey, Statement};

    let wrapped = format!("({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };

    fn eval_const_num(expr: &Expression<'_>) -> Option<f64> {
        use oxc_ast::ast::UnaryOperator;
        match expr {
            Expression::ParenthesizedExpression(p) => eval_const_num(&p.expression),
            Expression::NumericLiteral(n) if n.value.is_finite() => Some(n.value),
            Expression::UnaryExpression(u) => match u.operator {
                UnaryOperator::UnaryNegation => Some(-eval_const_num(&u.argument)?),
                UnaryOperator::UnaryPlus => eval_const_num(&u.argument),
                _ => None,
            },
            Expression::BinaryExpression(b) => eval_const_num_bin(b),
            _ => None,
        }
    }

    fn eval_const_num_bin(b: &oxc_ast::ast::BinaryExpression<'_>) -> Option<f64> {
        use oxc_ast::ast::BinaryOperator;
        let l = eval_const_num(&b.left)?;
        let r = eval_const_num(&b.right)?;
        let res = match b.operator {
            BinaryOperator::Addition => l + r,
            BinaryOperator::Subtraction => l - r,
            BinaryOperator::Multiplication => l * r,
            BinaryOperator::Division => {
                if r == 0.0 {
                    return None;
                }
                l / r
            }
            BinaryOperator::Remainder => {
                if r == 0.0 {
                    return None;
                }
                l % r
            }
            _ => return None,
        };
        res.is_finite().then_some(res)
    }

    fn eval_json(expr: &Expression<'_>, out: &mut String) -> Option<()> {
        match expr {
            Expression::ParenthesizedExpression(p) => eval_json(&p.expression, out),
            Expression::NullLiteral(_) => {
                out.push_str("null");
                Some(())
            }
            Expression::BooleanLiteral(b) => {
                out.push_str(if b.value { "true" } else { "false" });
                Some(())
            }
            Expression::NumericLiteral(n) => {
                if !n.value.is_finite() {
                    return None;
                }
                if n.value.fract() == 0.0 && n.value.abs() < 9007199254740991.0 {
                    out.push_str(&format!("{}", n.value as i64));
                } else {
                    out.push_str(&format!("{}", n.value));
                }
                Some(())
            }
            Expression::StringLiteral(s) => {
                let text = s.value.as_str()?;
                push_json_string(text, out);
                Some(())
            }
            // Optimization 50: Compile-time constant folding for static template literals, unary -/+/!, and arithmetic
            Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() && tpl.quasis.len() == 1 => {
                let text = tpl.quasis[0].value.cooked.as_ref()?.as_str()?;
                push_json_string(text, out);
                Some(())
            }
            Expression::UnaryExpression(u) => {
                use oxc_ast::ast::UnaryOperator;
                match u.operator {
                    UnaryOperator::UnaryNegation => {
                        let v = eval_const_num(&u.argument)?;
                        let neg = -v;
                        if !neg.is_finite() {
                            return None;
                        }
                        if neg.fract() == 0.0 && neg.abs() < 9007199254740991.0 {
                            out.push_str(&format!("{}", neg as i64));
                        } else {
                            out.push_str(&format!("{neg}"));
                        }
                        Some(())
                    }
                    UnaryOperator::LogicalNot => {
                        if let Expression::BooleanLiteral(b) = &u.argument {
                            out.push_str(if !b.value { "true" } else { "false" });
                            Some(())
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            Expression::BinaryExpression(b) => {
                let v = eval_const_num_bin(b)?;
                if !v.is_finite() {
                    return None;
                }
                if v.fract() == 0.0 && v.abs() < 9007199254740991.0 {
                    out.push_str(&format!("{}", v as i64));
                } else {
                    out.push_str(&format!("{v}"));
                }
                Some(())
            }
            Expression::ArrayExpression(arr) => {
                out.push('[');
                for (i, elem) in arr.elements.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let expr = match elem {
                        ArrayExpressionElement::SpreadElement(_)
                        | ArrayExpressionElement::Elision(_) => return None,
                        _ => elem.as_expression()?,
                    };
                    eval_json(expr, out)?;
                }
                out.push(']');
                Some(())
            }
            Expression::ObjectExpression(obj) => {
                out.push('{');
                for (i, prop) in obj.properties.iter().enumerate() {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    if p.shorthand {
                        return None;
                    }
                    if i > 0 {
                        out.push(',');
                    }
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    push_json_string(key, out);
                    out.push(':');
                    eval_json(&p.value, out)?;
                }
                out.push('}');
                Some(())
            }
            _ => None,
        }
    }

    fn push_json_string(s: &str, out: &mut String) {
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }

    let mut json = String::new();
    eval_json(&stmt.expression, &mut json)?;
    Some(json)
}

/// Compile a dynamic object/array literal into a fast string-concatenation JSON
/// template (bypassing `JSON.stringify` reflection and intermediate object allocation)
/// whenever every dynamic value is guaranteed non-undefined.
/// Fuses `__pyris_jstr(__pyris_decode(x))` into single-pass `__pyris_jstr_dec(x)` and
fn is_guaranteed_string_ast(
    e: &oxc_ast::ast::Expression<'_>,
    safe_raw_vars: &HashSet<&str>,
    known_string_vars: &HashSet<&str>,
) -> bool {
    use oxc_ast::ast::{Expression, LogicalOperator, UnaryOperator};
    match e {
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => true,
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => true,
        Expression::Identifier(id) => {
            matches!(
                id.name.as_str(),
                "pathname" | "method" | "__url" | "__pyris_req_id"
            ) || safe_raw_vars.contains(id.name.as_str())
                || known_string_vars.contains(id.name.as_str())
        }
        Expression::CallExpression(call) => {
            // Optimization 37: `String(x)` and `.toLowerCase()/.toUpperCase()/.trim()` on guaranteed strings
            match &call.callee {
                Expression::Identifier(id) => {
                    matches!(id.name.as_str(), "__pyris_decode" | "String")
                }
                Expression::StaticMemberExpression(mem) => {
                    let m = mem.property.name.as_str();
                    ((call.arguments.is_empty()
                        && matches!(
                            m,
                            "toLowerCase" | "toUpperCase" | "trim" | "trimStart" | "trimEnd"
                        ))
                        || matches!(
                            m,
                            "slice"
                                | "substring"
                                | "replace"
                                | "replaceAll"
                                | "padStart"
                                | "padEnd"
                                | "repeat"
                        ))
                        && is_guaranteed_string_ast(&mem.object, safe_raw_vars, known_string_vars)
                }
                _ => false,
            }
        }
        Expression::LogicalExpression(l) if l.operator == LogicalOperator::Coalesce => {
            is_string_or_nullish_ast(&l.left, safe_raw_vars, known_string_vars)
                && is_guaranteed_string_ast(&l.right, safe_raw_vars, known_string_vars)
        }
        Expression::ParenthesizedExpression(p) => {
            is_guaranteed_string_ast(&p.expression, safe_raw_vars, known_string_vars)
        }
        // Optimization 46: Ternary `cond ? strA : strB` in Fast-JSON template
        Expression::ConditionalExpression(cond) => {
            is_guaranteed_string_ast(&cond.consequent, safe_raw_vars, known_string_vars)
                && is_guaranteed_string_ast(&cond.alternate, safe_raw_vars, known_string_vars)
        }
        Expression::AwaitExpression(aw) => {
            matches!(
                &aw.argument,
                Expression::CallExpression(call)
                    if call.arguments.is_empty()
                        && matches!(
                            &call.callee,
                            Expression::StaticMemberExpression(mem)
                                if mem.property.name.as_str() == "text"
                                    && matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == "request")
                        )
            )
        }
        _ => false,
    }
}

fn is_string_or_nullish_ast(
    e: &oxc_ast::ast::Expression<'_>,
    safe_raw_vars: &HashSet<&str>,
    known_string_vars: &HashSet<&str>,
) -> bool {
    use oxc_ast::ast::{Expression, LogicalOperator};
    if is_guaranteed_string_ast(e, safe_raw_vars, known_string_vars) {
        return true;
    }
    match e {
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        Expression::NullLiteral(_) => true,
        Expression::CallExpression(call) => match &call.callee {
            Expression::Identifier(id) => {
                matches!(id.name.as_str(), "__pyris_query" | "__pyris_get_cookie")
            }
            Expression::StaticMemberExpression(mem) => {
                matches!(&mem.object, Expression::StaticMemberExpression(req_mem)
                    if req_mem.property.name.as_str() == "headers"
                    && matches!(&req_mem.object, Expression::Identifier(id) if id.name.as_str() == "request"))
                    && mem.property.name.as_str() == "get"
            }
            _ => false,
        },
        Expression::ParenthesizedExpression(p) => {
            is_string_or_nullish_ast(&p.expression, safe_raw_vars, known_string_vars)
        }
        Expression::LogicalExpression(l) if l.operator == LogicalOperator::Coalesce => {
            matches!(l.right, Expression::NullLiteral(_))
                || is_string_or_nullish_ast(&l.right, safe_raw_vars, known_string_vars)
        }
        _ => false,
    }
}

/// Checks whether a standalone JS expression string is guaranteed to evaluate to a JS `string`.
pub(super) fn is_guaranteed_string_expr(js_expr: &str, known_string_vars: &HashSet<String>) -> bool {
    use oxc_ast::ast::{Expression, Statement};
    let wrapped = format!("({js_expr});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return false;
    };
    let mut expr = &stmt.expression;
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    let empty: HashSet<&str> = HashSet::new();
    let known_refs: HashSet<&str> = known_string_vars.iter().map(|s| s.as_str()).collect();
    is_guaranteed_string_ast(expr, &empty, &known_refs)
}

/// Checks whether a standalone JS expression string evaluates to `string | null | undefined`.
pub(super) fn is_string_or_nullish_expr(js_expr: &str, known_string_vars: &HashSet<String>) -> bool {
    use oxc_ast::ast::{Expression, Statement};
    let wrapped = format!("({js_expr});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return false;
    };
    let mut expr = &stmt.expression;
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    let empty: HashSet<&str> = HashSet::new();
    let known_refs: HashSet<&str> = known_string_vars.iter().map(|s| s.as_str()).collect();
    is_string_or_nullish_ast(expr, &empty, &known_refs)
}

/// If a guard condition has the form `ident !== "literal"` (or `"literal" !== ident`),
/// returns `Some((ident, literal_value))` because falling through the guard proves
/// `ident === literal_value` (a compile-time string constant).
pub(super) fn extract_guarded_string_eq(cond_js: &str) -> Option<(String, String)> {
    use oxc_ast::ast::{BinaryOperator, Expression, Statement};
    let wrapped = format!("({cond_js});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let mut expr = &stmt.expression;
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    let Expression::BinaryExpression(bin) = expr else {
        return None;
    };
    if bin.operator != BinaryOperator::StrictInequality {
        return None;
    }
    match (&bin.left, &bin.right) {
        (Expression::Identifier(id), Expression::StringLiteral(s))
        | (Expression::StringLiteral(s), Expression::Identifier(id)) => {
            Some((id.name.to_string(), s.value.as_str()?.to_string()))
        }
        _ => None,
    }
}

/// Extracts all identifier names `x` proved to be JS strings after falling through
/// an early-return/throw guard `if (typeof x !== "string" || ...)` (or `"string" !== typeof x`).
pub(super) fn extract_guarded_typeof_string(cond_js: &str) -> Vec<String> {
    use oxc_ast::ast::{BinaryOperator, Expression, LogicalOperator, Statement, UnaryOperator};
    let wrapped = format!("({cond_js});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return Vec::new();
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return Vec::new();
    };
    fn collect<'a>(e: &'a Expression<'a>, out: &mut Vec<String>) {
        match e {
            Expression::ParenthesizedExpression(p) => collect(&p.expression, out),
            Expression::LogicalExpression(l) if l.operator == LogicalOperator::Or => {
                collect(&l.left, out);
                collect(&l.right, out);
            }
            Expression::BinaryExpression(bin)
                if matches!(
                    bin.operator,
                    BinaryOperator::StrictInequality | BinaryOperator::Inequality
                ) =>
            {
                let check = |u: &Expression<'_>, lit: &Expression<'_>| -> Option<String> {
                    if let (Expression::UnaryExpression(un), Expression::StringLiteral(s)) = (u, lit)
                    {
                        if un.operator == UnaryOperator::Typeof && s.value.as_str() == Some("string")
                        {
                            if let Expression::Identifier(id) = &un.argument {
                                return Some(id.name.to_string());
                            }
                        }
                    }
                    None
                };
                if let Some(name) =
                    check(&bin.left, &bin.right).or_else(|| check(&bin.right, &bin.left))
                {
                    out.push(name);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    collect(&stmt.expression, &mut out);
    out
}

/// If `expr_src` is a plain JS string literal (possibly parenthesized), returns its string value.
pub(super) fn extract_js_string_literal(expr_src: &str) -> Option<String> {
    use oxc_ast::ast::{Expression, Statement};
    let wrapped = format!("({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let mut expr = &stmt.expression;
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    match expr {
        Expression::StringLiteral(s) => Some(s.value.as_str()?.to_string()),
        _ => None,
    }
}

/// skips escaping/decoding completely for `safe_raw_vars` (e.g., `[0-9]+`).
pub(super) fn try_compile_fast_json_template(
    js_expr: &str,
    safe_raw_vars: &HashSet<&str>,
    known_string_vars: &HashSet<&str>,
) -> Option<String> {
    use oxc_ast::ast::{
        ArrayExpressionElement, Expression, LogicalOperator, ObjectPropertyKind, PropertyKey,
        Statement,
    };

    let wrapped = format!("({js_expr});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let mut expr = &stmt.expression;
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    if !matches!(
        expr,
        Expression::ObjectExpression(_) | Expression::ArrayExpression(_)
    ) {
        return None;
    }

    fn extract_decode_arg<'a>(e: &'a Expression<'a>) -> Option<&'a Expression<'a>> {
        match e {
            Expression::ParenthesizedExpression(p) => extract_decode_arg(&p.expression),
            Expression::CallExpression(call) if call.arguments.len() == 1 => {
                if matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "__pyris_decode")
                {
                    call.arguments[0].as_expression()
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NumKind {
        Finite,
        General,
    }

    fn classify_number_expr(e: &Expression<'_>) -> Option<NumKind> {
        use oxc_ast::ast::{BinaryOperator, UnaryOperator};
        match e {
            Expression::ParenthesizedExpression(p) => classify_number_expr(&p.expression),
            Expression::NumericLiteral(_) => Some(NumKind::Finite),
            Expression::UnaryExpression(u) => match u.operator {
                UnaryOperator::BitwiseNot => Some(NumKind::Finite),
                UnaryOperator::UnaryNegation | UnaryOperator::UnaryPlus => Some(NumKind::General),
                _ => None,
            },
            Expression::BinaryExpression(b) => match b.operator {
                BinaryOperator::BitwiseOR
                | BinaryOperator::BitwiseXOR
                | BinaryOperator::BitwiseAnd
                | BinaryOperator::ShiftLeft
                | BinaryOperator::ShiftRight
                | BinaryOperator::ShiftRightZeroFill => Some(NumKind::Finite),
                BinaryOperator::Subtraction
                | BinaryOperator::Multiplication
                | BinaryOperator::Division
                | BinaryOperator::Remainder
                | BinaryOperator::Exponential => Some(NumKind::General),
                BinaryOperator::Addition => {
                    if classify_number_expr(&b.left).is_some()
                        && classify_number_expr(&b.right).is_some()
                    {
                        Some(NumKind::General)
                    } else {
                        None
                    }
                }
                _ => None,
            },
            Expression::CallExpression(call) => match &call.callee {
                Expression::Identifier(id)
                    if matches!(id.name.as_str(), "Number" | "parseInt" | "parseFloat") =>
                {
                    Some(NumKind::General)
                }
                Expression::StaticMemberExpression(mem) => {
                    if let Expression::Identifier(obj) = &mem.object {
                        if obj.name.as_str() == "Date" && mem.property.name.as_str() == "now" {
                            return Some(NumKind::Finite);
                        }
                        if obj.name.as_str() == "Math"
                            && matches!(
                                mem.property.name.as_str(),
                                "floor" | "ceil" | "round" | "trunc" | "abs" | "min" | "max" | "sqrt" | "pow"
                            )
                        {
                            return Some(NumKind::General);
                        }
                    }
                    None
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn is_guaranteed_primitive_json(
        e: &Expression<'_>,
        safe_raw_vars: &HashSet<&str>,
        known_string_vars: &HashSet<&str>,
    ) -> bool {
        use oxc_ast::ast::{BinaryOperator, UnaryOperator};
        match e {
            Expression::ParenthesizedExpression(p) => {
                is_guaranteed_primitive_json(&p.expression, safe_raw_vars, known_string_vars)
            }
            Expression::UnaryExpression(u) => u.operator == UnaryOperator::LogicalNot,
            Expression::BinaryExpression(b) => matches!(
                b.operator,
                BinaryOperator::StrictEquality
                    | BinaryOperator::StrictInequality
                    | BinaryOperator::Equality
                    | BinaryOperator::Inequality
                    | BinaryOperator::LessThan
                    | BinaryOperator::LessEqualThan
                    | BinaryOperator::GreaterThan
                    | BinaryOperator::GreaterEqualThan
            ),
            Expression::StaticMemberExpression(mem) => mem.property.name.as_str() == "length",
            Expression::CallExpression(call) => match &call.callee {
                Expression::Identifier(id) => id.name.as_str() == "Boolean",
                Expression::StaticMemberExpression(mem) => {
                    (matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == "Array")
                        && mem.property.name.as_str() == "isArray")
                        || (matches!(
                            mem.property.name.as_str(),
                            "startsWith" | "endsWith" | "includes"
                        ) && is_guaranteed_string_ast(
                            &mem.object,
                            safe_raw_vars,
                            known_string_vars,
                        ))
                }
                _ => false,
            },
            Expression::ConditionalExpression(cond) => {
                (is_guaranteed_primitive_json(&cond.consequent, safe_raw_vars, known_string_vars)
                    || matches!(cond.consequent, Expression::BooleanLiteral(_) | Expression::NumericLiteral(_) | Expression::NullLiteral(_)))
                    && (is_guaranteed_primitive_json(&cond.alternate, safe_raw_vars, known_string_vars)
                        || matches!(cond.alternate, Expression::BooleanLiteral(_) | Expression::NumericLiteral(_) | Expression::NullLiteral(_)))
            }
            _ => false,
        }
    }

    fn is_tighter_than_add(e: &Expression<'_>) -> bool {
        matches!(
            e,
            Expression::Identifier(_)
                | Expression::StaticMemberExpression(_)
                | Expression::ComputedMemberExpression(_)
                | Expression::CallExpression(_)
                | Expression::UnaryExpression(_)
        )
    }

    enum Chunk {
        Lit(String),
        Dyn(String),
    }

    fn emit_val(
        val: &Expression<'_>,
        wrapped: &str,
        safe_raw_vars: &HashSet<&str>,
        known_string_vars: &HashSet<&str>,
        cur_lit: &mut String,
        chunks: &mut Vec<Chunk>,
        has_dyn: &mut bool,
    ) -> Option<()> {
        let val = match val {
            Expression::ParenthesizedExpression(p) => &p.expression,
            other => other,
        };
        let vspan = val.span();
        let vsrc = &wrapped[vspan.start as usize..vspan.end as usize];

        if let Some(const_json) = try_pre_serialize_json_expr(vsrc) {
            cur_lit.push_str(&const_json);
            return Some(());
        }

        match val {
            Expression::ObjectExpression(obj) => {
                cur_lit.push('{');
                let mut has_guaranteed_before = false;
                let mut has_maybe_empty_before = false;
                let total_props = obj.properties.len();
                for (i, prop) in obj.properties.iter().enumerate() {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    if has_maybe_empty_before {
                        return None;
                    }
                    let saved_lit_len = cur_lit.len();
                    let saved_chunks_len = chunks.len();
                    let saved_has_dyn = *has_dyn;
                    if has_guaranteed_before {
                        cur_lit.push(',');
                    }
                    cur_lit.push_str(&format!("{key:?}:"));
                    if emit_val(
                        &p.value,
                        wrapped,
                        safe_raw_vars,
                        known_string_vars,
                        cur_lit,
                        chunks,
                        has_dyn,
                    )
                    .is_some()
                    {
                        has_guaranteed_before = true;
                    } else {
                        cur_lit.truncate(saved_lit_len);
                        chunks.truncate(saved_chunks_len);
                        *has_dyn = saved_has_dyn;
                        let pspan = p.value.span();
                        let psrc = &wrapped[pspan.start as usize..pspan.end as usize];
                        let key_prefix = format!("{key:?}:");
                        if !has_guaranteed_before && i + 1 < total_props {
                            let has_guaranteed_after = obj.properties[i + 1..].iter().any(|next_prop| {
                                let ObjectPropertyKind::ObjectProperty(np) = next_prop else {
                                    return false;
                                };
                                let mut tmp_lit = String::new();
                                let mut tmp_chunks = Vec::new();
                                let mut tmp_dyn = false;
                                emit_val(
                                    &np.value,
                                    wrapped,
                                    safe_raw_vars,
                                    known_string_vars,
                                    &mut tmp_lit,
                                    &mut tmp_chunks,
                                    &mut tmp_dyn,
                                )
                                .is_some()
                            });
                            if !has_guaranteed_after {
                                // Round 58: All properties in this object are optional (none guaranteed).
                                // Combine them with `__pyris_jcat(a, b)` = `a && b ? a + "," + b : a || b`
                                // for zero-object-allocation Fast JSON without JSON.stringify({ ... }).
                                if i != 0 {
                                    return None;
                                }
                                let mut opt_parts: Vec<String> = Vec::with_capacity(total_props);
                                for prop in &obj.properties {
                                    let ObjectPropertyKind::ObjectProperty(op) = prop else {
                                        return None;
                                    };
                                    let ok = match &op.key {
                                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                        _ => return None,
                                    };
                                    let ospan = op.value.span();
                                    let osrc = &wrapped[ospan.start as usize..ospan.end as usize];
                                    let ok_prefix = format!("{ok:?}:");
                                    opt_parts.push(format!("__pyris_jkv({ok_prefix:?}, {osrc}, \"\")"));
                                }
                                let mut acc = opt_parts[0].clone();
                                for part in &opt_parts[1..] {
                                    acc = format!("__pyris_jcat({acc}, {part})");
                                }
                                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                                chunks.push(Chunk::Dyn(acc));
                                *has_dyn = true;
                                cur_lit.push('}');
                                return Some(());
                            }
                            chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                            chunks.push(Chunk::Dyn(format!(
                                "__pyris_jkv_t({key_prefix:?}, {psrc})"
                            )));
                            *has_dyn = true;
                        } else {
                            let sep = if has_guaranteed_before { "," } else { "" };
                            chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                            chunks.push(Chunk::Dyn(format!(
                                "__pyris_jkv({key_prefix:?}, {psrc}, {sep:?})"
                            )));
                            *has_dyn = true;
                            if !has_guaranteed_before {
                                has_maybe_empty_before = true;
                            }
                        }
                    }
                }
                cur_lit.push('}');
                Some(())
            }
            Expression::ArrayExpression(arr) => {
                cur_lit.push('[');
                for (i, elem) in arr.elements.iter().enumerate() {
                    if i > 0 {
                        cur_lit.push(',');
                    }
                    let e = match elem {
                        ArrayExpressionElement::SpreadElement(_)
                        | ArrayExpressionElement::Elision(_) => return None,
                        _ => elem.as_expression()?,
                    };
                    emit_val(
                        e,
                        wrapped,
                        safe_raw_vars,
                        known_string_vars,
                        cur_lit,
                        chunks,
                        has_dyn,
                    )?;
                }
                cur_lit.push(']');
                Some(())
            }
            Expression::Identifier(id) if safe_raw_vars.contains(id.name.as_str()) => {
                // Safe raw ASCII param or requestId (`[\w\-=]`) needs neither decoding nor JSON escaping
                cur_lit.push('"');
                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                chunks.push(Chunk::Dyn(id.name.as_str().to_string()));
                cur_lit.push('"');
                *has_dyn = true;
                Some(())
            }
            Expression::UnaryExpression(u)
                if matches!(u.operator, oxc_ast::ast::UnaryOperator::Typeof) =>
            {
                // `typeof x` is always a lowercase ASCII type keyword, never needs JSON escaping
                cur_lit.push('"');
                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                chunks.push(Chunk::Dyn(format!("({vsrc})")));
                cur_lit.push('"');
                *has_dyn = true;
                Some(())
            }
            _ if is_guaranteed_string_ast(val, safe_raw_vars, known_string_vars) => {
                if let Some(inner_arg) = extract_decode_arg(val) {
                    let aspan = inner_arg.span();
                    let asrc = &wrapped[aspan.start as usize..aspan.end as usize];
                    cur_lit.push('"');
                    chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                    chunks.push(Chunk::Dyn(format!("__pyris_jstr_dec({asrc})")));
                    cur_lit.push('"');
                } else {
                    chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                    chunks.push(Chunk::Dyn(format!("__pyris_jstr({vsrc})")));
                }
                *has_dyn = true;
                Some(())
            }
            _ if is_guaranteed_primitive_json(val, safe_raw_vars, known_string_vars) => {
                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                if is_tighter_than_add(val) {
                    chunks.push(Chunk::Dyn(vsrc.to_string()));
                } else {
                    chunks.push(Chunk::Dyn(format!("({vsrc})")));
                }
                *has_dyn = true;
                Some(())
            }
            _ if classify_number_expr(val).is_some() => {
                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                if classify_number_expr(val) == Some(NumKind::Finite) {
                    if is_tighter_than_add(val) {
                        chunks.push(Chunk::Dyn(vsrc.to_string()));
                    } else {
                        chunks.push(Chunk::Dyn(format!("({vsrc})")));
                    }
                } else {
                    chunks.push(Chunk::Dyn(format!("__pyris_jnum({vsrc})")));
                }
                *has_dyn = true;
                Some(())
            }
            Expression::LogicalExpression(l)
                if l.operator == LogicalOperator::Coalesce
                    && matches!(l.right, Expression::NullLiteral(_))
                    && is_string_or_nullish_ast(&l.left, safe_raw_vars, known_string_vars) =>
            {
                let lspan = l.left.span();
                let lsrc = &wrapped[lspan.start as usize..lspan.end as usize];
                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                if matches!(l.left, Expression::Identifier(_)) {
                    chunks.push(Chunk::Dyn(format!(
                        "({lsrc} == null ? \"null\" : __pyris_jstr({lsrc}))"
                    )));
                } else {
                    chunks.push(Chunk::Dyn(format!("__pyris_jstr_n({lsrc})")));
                }
                *has_dyn = true;
                Some(())
            }
            _ => None,
        }
    }

    let mut chunks: Vec<Chunk> = Vec::new();
    let mut cur_lit = String::new();
    let mut has_dyn = false;
    emit_val(
        expr,
        &wrapped,
        safe_raw_vars,
        known_string_vars,
        &mut cur_lit,
        &mut chunks,
        &mut has_dyn,
    )?;
    if !cur_lit.is_empty() {
        chunks.push(Chunk::Lit(cur_lit));
    }

    if !has_dyn {
        return None;
    }

    let jdec_seg_count = chunks
        .iter()
        .filter(|c| match c {
            Chunk::Dyn(d) => d
                .strip_prefix("__pyris_jstr_dec(__s")
                .and_then(|r| r.strip_suffix(')'))
                .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())),
            _ => false,
        })
        .count();

    let parts: Vec<String> = chunks
        .iter()
        .filter_map(|c| match c {
            Chunk::Lit(s) if s.is_empty() => None,
            Chunk::Lit(s) => Some(format!("{s:?}")),
            Chunk::Dyn(d) => Some(d.clone()),
        })
        .collect();
    let slow_expr = parts.join(" + ");

    if jdec_seg_count >= 2 {
        let mut tpl = String::from("`");
        for c in &chunks {
            match c {
                Chunk::Lit(s) => {
                    let bytes = s.as_bytes();
                    let mut i = 0;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'\\' => tpl.push_str("\\\\"),
                            b'`' => tpl.push_str("\\`"),
                            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
                                tpl.push_str("\\${");
                                i += 1;
                            }
                            b'\r' => tpl.push_str("\\r"),
                            b'\n' => tpl.push_str("\\n"),
                            _ => {
                                let ch = s[i..].chars().next().unwrap();
                                tpl.push(ch);
                                i += ch.len_utf8();
                                continue;
                            }
                        }
                        i += 1;
                    }
                }
                Chunk::Dyn(d) => {
                    tpl.push_str("${");
                    if let Some(inner) = d
                        .strip_prefix("__pyris_jstr_dec(")
                        .and_then(|r| r.strip_suffix(')'))
                        .filter(|seg| {
                            seg.strip_prefix("__s")
                                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                        })
                    {
                        tpl.push_str(inner);
                    } else {
                        tpl.push_str(d);
                    }
                    tpl.push('}');
                }
            }
        }
        tpl.push('`');
        return Some(format!("__PYRIS_JDEC_RE.test(pathname) ? {slow_expr} : {tpl}"));
    }

    Some(slow_expr)
}
