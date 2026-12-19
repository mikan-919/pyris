//! Environment prop substitution, type/safety analysis, and AST helpers for JSX AOT.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrayExpressionElement, BinaryOperator, Expression, LogicalOperator, ObjectPropertyKind,
    PropertyKey, Statement, UnaryOperator,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use super::BoundProp;

pub(super) fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

pub(super) fn is_jsx_call(expr: &Expression<'_>, jsx_fns: &HashSet<String>) -> bool {
    let Expression::CallExpression(call) = unwrap_parens(expr) else {
        return false;
    };
    let Expression::Identifier(callee) = &call.callee else {
        return false;
    };
    jsx_fns.contains(callee.name.as_str())
}

/// Try to extract an AOT-fusable `jsxRenderer(...)` OR custom `c.setRenderer((content) => c.html(...))` middleware.

pub(super) fn parse_boolean_literal_str(expr_src: &str) -> Option<bool> {
    match expr_src.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => {
            let wrapped = format!("({expr_src});");
            let allocator = Allocator::default();
            let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
            if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
                return None;
            }
            let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
                return None;
            };
            match unwrap_parens(&stmt.expression) {
                Expression::BooleanLiteral(b) => Some(b.value),
                _ => None,
            }
        }
    }
}

pub(super) fn is_guaranteed_boolean_expr_str(expr_src: &str) -> bool {
    let wrapped = format!("({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return false;
    };
    is_guaranteed_boolean_expr(&stmt.expression)
}

pub(super) fn is_guaranteed_boolean_expr(expr: &Expression<'_>) -> bool {
    match unwrap_parens(expr) {
        Expression::BooleanLiteral(_) => true,
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::LogicalNot,
        Expression::BinaryExpression(b) => matches!(
            b.operator,
            BinaryOperator::Equality
                | BinaryOperator::Inequality
                | BinaryOperator::StrictEquality
                | BinaryOperator::StrictInequality
                | BinaryOperator::LessThan
                | BinaryOperator::LessEqualThan
                | BinaryOperator::GreaterThan
                | BinaryOperator::GreaterEqualThan
                | BinaryOperator::In
                | BinaryOperator::Instanceof
        ),
        Expression::LogicalExpression(l)
            if matches!(l.operator, LogicalOperator::And | LogicalOperator::Or) =>
        {
            is_guaranteed_boolean_expr(&l.left) && is_guaranteed_boolean_expr(&l.right)
        }
        Expression::CallExpression(c) => {
            matches!(&c.callee, Expression::Identifier(id) if id.name.as_str() == "Boolean")
        }
        _ => false,
    }
}

pub(super) fn contains_jsx_expr(expr: &Expression<'_>, jsx_fns: &HashSet<String>) -> bool {
    is_jsx_call(expr, jsx_fns)
}


pub(super) fn lookup_bound_prop<'a>(
    expr: &Expression<'_>,
    env: &'a HashMap<String, BoundProp>,
) -> Option<&'a BoundProp> {
    if env.is_empty() {
        return None;
    }
    match expr {
        Expression::Identifier(id) => env.get(id.name.as_str()),
        Expression::StaticMemberExpression(mem) => {
            if let Expression::Identifier(obj) = unwrap_parens(&mem.object) {
                let key = format!("{}.{}", obj.name.as_str(), mem.property.name.as_str());
                env.get(&key)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Parse an expression string and substitute bound props from `env`.
pub(super) fn resolve_expr_str_with_env(
    expr_src: &str,
    env: &HashMap<String, BoundProp>,
    allow_await: bool,
) -> Option<String> {
    let wrapped = if allow_await {
        format!("async () => ({expr_src});")
    } else {
        format!("({expr_src});")
    };
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let target = if allow_await {
        let Expression::ArrowFunctionExpression(arrow) = &stmt.expression else {
            return None;
        };
        unwrap_parens(arrow.body.as_expression()?)
    } else {
        unwrap_parens(&stmt.expression)
    };
    resolve_expr_with_env(target, &wrapped, env)
}

/// Resolve an expression to JS source, substituting any bound props from `env` via AST span replacement.
pub(super) fn resolve_expr_with_env(
    expr: &Expression<'_>,
    src: &str,
    env: &HashMap<String, BoundProp>,
) -> Option<String> {
    if let Some(bound) = lookup_bound_prop(expr, env) {
        return match bound {
            BoundProp::Expr(s) | BoundProp::LocalString(s) => Some(s.clone()),
            BoundProp::CompiledRawHtml(_) => None,
        };
    }
    let span = expr.span();
    let raw = &src[span.start as usize..span.end as usize];
    if env.is_empty() {
        return Some(raw.to_string());
    }

    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    if !collect_env_replacements(expr, env, &mut replacements) {
        return None;
    }
    if replacements.is_empty() {
        return Some(raw.to_string());
    }

    let base = span.start as usize;
    replacements.sort_by_key(|r| r.0);
    let mut out = String::with_capacity(raw.len() + 32);
    let mut cursor = base;
    for (start, end, rep) in replacements {
        if start < cursor || end > span.end as usize {
            return None;
        }
        out.push_str(&src[cursor..start]);
        out.push_str(&rep);
        cursor = end;
    }
    out.push_str(&src[cursor..span.end as usize]);
    Some(out)
}

fn collect_env_replacements(
    expr: &Expression<'_>,
    env: &HashMap<String, BoundProp>,
    reps: &mut Vec<(usize, usize, String)>,
) -> bool {
    if let Some(bound) = lookup_bound_prop(expr, env) {
        return match bound {
            BoundProp::Expr(s) => {
                let sp = expr.span();
                let is_ident = !s.is_empty()
                    && s.as_bytes()
                        .first()
                        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_' || *b == b'$')
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$');
                let replacement = if is_ident {
                    s.clone()
                } else {
                    format!("({s})")
                };
                reps.push((sp.start as usize, sp.end as usize, replacement));
                true
            }
            BoundProp::LocalString(_) => true,
            BoundProp::CompiledRawHtml(_) => false,
        };
    }
    match expr {
        Expression::Identifier(_)
        | Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_) => true,
        Expression::ParenthesizedExpression(p) => collect_env_replacements(&p.expression, env, reps),
        Expression::UnaryExpression(u) => collect_env_replacements(&u.argument, env, reps),
        Expression::AwaitExpression(a) => collect_env_replacements(&a.argument, env, reps),
        Expression::NewExpression(n) => {
            collect_env_replacements(&n.callee, env, reps)
                && n.arguments.iter().all(|a| {
                    a.as_expression()
                        .is_some_and(|e| collect_env_replacements(e, env, reps))
                })
        }
        Expression::BinaryExpression(b) => {
            collect_env_replacements(&b.left, env, reps)
                && collect_env_replacements(&b.right, env, reps)
        }
        Expression::LogicalExpression(l) => {
            collect_env_replacements(&l.left, env, reps)
                && collect_env_replacements(&l.right, env, reps)
        }
        Expression::ConditionalExpression(c) => {
            collect_env_replacements(&c.test, env, reps)
                && collect_env_replacements(&c.consequent, env, reps)
                && collect_env_replacements(&c.alternate, env, reps)
        }
        Expression::TemplateLiteral(t) => t
            .expressions
            .iter()
            .all(|e| collect_env_replacements(e, env, reps)),
        Expression::StaticMemberExpression(m) => collect_env_replacements(&m.object, env, reps),
        Expression::ComputedMemberExpression(m) => {
            collect_env_replacements(&m.object, env, reps)
                && collect_env_replacements(&m.expression, env, reps)
        }
        Expression::CallExpression(c) => {
            collect_env_replacements(&c.callee, env, reps)
                && c.arguments.iter().all(|a| {
                    a.as_expression()
                        .is_some_and(|e| collect_env_replacements(e, env, reps))
                })
        }
        Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
            ArrayExpressionElement::Elision(_) => true,
            ArrayExpressionElement::SpreadElement(s) => {
                collect_env_replacements(&s.argument, env, reps)
            }
            _ => el
                .as_expression()
                .is_some_and(|e| collect_env_replacements(e, env, reps)),
        }),
        Expression::ObjectExpression(obj) => obj.properties.iter().all(|p| match p {
            ObjectPropertyKind::ObjectProperty(op) => {
                let key_ok = match &op.key {
                    PropertyKey::StaticIdentifier(_)
                    | PropertyKey::StaticStringLiteral(_)
                    | PropertyKey::StringLiteral(_)
                    | PropertyKey::NumericLiteral(_) => true,
                    other => other
                        .as_expression()
                        .is_some_and(|e| collect_env_replacements(e, env, reps)),
                };
                key_ok && collect_env_replacements(&op.value, env, reps)
            }
            ObjectPropertyKind::SpreadProperty(sp) => {
                collect_env_replacements(&sp.argument, env, reps)
            }
            ObjectPropertyKind::MethodProperty(_) => false,
        }),
        _ => false,
    }
}

pub(super) fn is_safe_raw_literal(expr: &Expression<'_>) -> bool {
    match unwrap_parens(expr) {
        Expression::NumericLiteral(_) => true,
        Expression::StringLiteral(s) => s.value.as_str().is_some_and(|st| {
            !st.bytes()
                .any(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
        }),
        _ => false,
    }
}

pub(super) fn is_safe_raw_expr(
    expr_src: &str,
    expr: &Expression<'_>,
    safe_raw_vars: &HashSet<&str>,
) -> bool {
    if safe_raw_vars.contains(expr_src.trim()) {
        return true;
    }
    match unwrap_parens(expr) {
        Expression::NumericLiteral(_) => true,
        Expression::ConditionalExpression(c) => {
            is_safe_raw_literal(&c.consequent) && is_safe_raw_literal(&c.alternate)
        }
        _ => false,
    }
}

pub(super) fn is_guaranteed_string_expr(expr_src: &str, expr: &Expression<'_>) -> bool {
    let t = expr_src.trim();
    if t.starts_with("__pyris_decode(") {
        return true;
    }
    match unwrap_parens(expr) {
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => true,
        Expression::ConditionalExpression(c) => {
            is_guaranteed_string_expr("", &c.consequent)
                && is_guaranteed_string_expr("", &c.alternate)
        }
        Expression::CallExpression(call) => {
            if let Expression::Identifier(id) = &call.callee {
                return id.name.as_str() == "String" || id.name.as_str() == "__pyris_decode";
            }
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                return matches!(
                    mem.property.name.as_str(),
                    "toLowerCase" | "toUpperCase" | "trim" | "trimStart" | "trimEnd" | "toString"
                );
            }
            false
        }
        Expression::AwaitExpression(aw) => {
            if let Expression::CallExpression(call) = unwrap_parens(&aw.argument) {
                if call.arguments.len() == 1 {
                    if let Expression::StaticMemberExpression(mem) = &call.callee {
                        if matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == "Promise")
                            && mem.property.name.as_str() == "resolve"
                        {
                            if let Some(arg) = call.arguments[0].as_expression() {
                                return is_guaranteed_string_expr("", arg);
                            }
                        }
                    }
                }
            }
            false
        }
        _ => false,
    }
}

pub(super) fn is_guaranteed_string_expr_str(expr_src: &str) -> bool {
    let wrapped = format!("async () => ({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return false;
    };
    let Expression::ArrowFunctionExpression(arrow) = &stmt.expression else {
        return false;
    };
    let Some(e) = arrow.body.as_expression() else {
        return false;
    };
    is_guaranteed_string_expr(expr_src, e)
}

pub(super) fn extract_decode_param_var(expr_src: &str) -> Option<&str> {
    let t = expr_src.trim();
    let inner = t.strip_prefix("__pyris_decode(")?.strip_suffix(')')?;
    if inner.starts_with("__s") && inner[3..].bytes().all(|b| b.is_ascii_digit()) {
        Some(inner)
    } else {
        None
    }
}

pub(super) fn prop_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
            s.value.as_str().map(|v| v.to_string())
        }
        _ => None,
    }
}

pub(super) fn unquote_js_string(js_lit: &str) -> Option<String> {
    let wrapped = format!("({js_lit});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let Expression::StringLiteral(s) = unwrap_parens(&stmt.expression) else {
        return None;
    };
    s.value.as_str().map(|v| v.to_string())
}

/// Check if an emitted HTML JS expression calls any non-builtin user function (which could throw).
pub(super) fn expr_has_non_builtin_call(js_expr: &str) -> bool {
    let wrapped = format!("({js_expr});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return true;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return true;
    };
    check_expr_has_user_call(&stmt.expression)
}

fn check_expr_has_user_call(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::Identifier(_) => false,
        Expression::ParenthesizedExpression(p) => check_expr_has_user_call(&p.expression),
        Expression::UnaryExpression(u) => check_expr_has_user_call(&u.argument),
        Expression::StaticMemberExpression(mem) => check_expr_has_user_call(&mem.object),
        Expression::ComputedMemberExpression(mem) => {
            check_expr_has_user_call(&mem.object) || check_expr_has_user_call(&mem.expression)
        }
        Expression::ArrayExpression(arr) => arr
            .elements
            .iter()
            .any(|el| el.as_expression().is_none_or(check_expr_has_user_call)),
        Expression::BinaryExpression(b) => {
            check_expr_has_user_call(&b.left) || check_expr_has_user_call(&b.right)
        }
        Expression::LogicalExpression(l) => {
            check_expr_has_user_call(&l.left) || check_expr_has_user_call(&l.right)
        }
        Expression::ConditionalExpression(c) => {
            check_expr_has_user_call(&c.test)
                || check_expr_has_user_call(&c.consequent)
                || check_expr_has_user_call(&c.alternate)
        }
        Expression::TemplateLiteral(t) => t.expressions.iter().any(check_expr_has_user_call),
        Expression::CallExpression(call) => {
            if matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "__pyris_hmap")
            {
                return call.arguments.iter().any(|a| match a.as_expression() {
                    Some(Expression::ArrowFunctionExpression(arrow)) => {
                        arrow.body.as_expression().is_none_or(check_expr_has_user_call)
                    }
                    Some(e) => check_expr_has_user_call(e),
                    None => true,
                });
            }
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                if call.arguments.is_empty()
                    && matches!(
                        mem.property.name.as_str(),
                        "toLowerCase" | "toUpperCase" | "trim" | "trimStart" | "trimEnd"
                    )
                    && is_guaranteed_string_expr("", &mem.object)
                {
                    return check_expr_has_user_call(&mem.object);
                }
            }
            let is_safe_builtin = matches!(
                &call.callee,
                Expression::Identifier(id)
                    if matches!(
                        id.name.as_str(),
                        "__pyris_hesc"
                            | "__pyris_hesc_dec"
                            | "__pyris_hchild"
                            | "__pyris_hattr"
                            | "__pyris_decode"
                            | "__pyris_query"
                            | "String"
                            | "Boolean"
                    )
            );
            if !is_safe_builtin {
                return true;
            }
            call.arguments
                .iter()
                .any(|a| a.as_expression().is_none_or(check_expr_has_user_call))
        }
        _ => true,
    }
}
