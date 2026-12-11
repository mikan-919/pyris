//! Core JSX (`_jsx` / `_jsxs`) and `hono/html` template compilation into `HtmlChunk`s.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrayExpressionElement, BindingPattern, CallExpression, Expression, LogicalOperator,
    ObjectPropertyKind, Statement,
};
use oxc_parser::Parser;
use oxc_span::SourceType;

use super::discovery::extract_single_return_arrow;

use super::env::{
    contains_jsx_expr, is_guaranteed_boolean_expr_str, is_guaranteed_string_expr, is_jsx_call,
    is_safe_raw_expr, lookup_bound_prop, parse_boolean_literal_str, prop_key_name,
    resolve_expr_str_with_env, resolve_expr_with_env, unwrap_parens,
};
use super::{
    BoundProp, ComponentParam, ComponentStmt, HtmlChunk, JsxContext, camel_to_kebab_css,
    escape_html_static, finalize_chunks, is_boolean_attr, is_empty_tag, is_safe_static_css_value,
    is_unitless_css_prop, is_valid_css_prop_name,
};

pub(super) fn compile_jsx_str_into_chunks(
    expr_src: &str,
    ctx: &JsxContext,
    safe_raw_vars: &HashSet<&str>,
    env: &HashMap<String, BoundProp>,
    depth: usize,
    visiting: &mut HashSet<String>,
    inlined_components: &mut HashSet<String>,
    chunks: &mut Vec<HtmlChunk>,
) -> Option<()> {
    let wrapped = format!("({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let expr = unwrap_parens(&stmt.expression);
    if let Expression::TaggedTemplateExpression(tt) = expr {
        if is_html_tagged_template(tt, &ctx.html_tag_ids) {
            return compile_html_tagged_template(
                tt,
                &wrapped,
                ctx,
                safe_raw_vars,
                env,
                depth,
                visiting,
                inlined_components,
                chunks,
            );
        }
    }
    if !is_jsx_call(expr, &ctx.jsx_fns) {
        return None;
    }
    let Expression::CallExpression(call) = expr else {
        return None;
    };
    compile_jsx_call(
        call,
        &wrapped,
        ctx,
        safe_raw_vars,
        env,
        depth,
        visiting,
        inlined_components,
        chunks,
    )
}

fn is_html_tagged_template(
    tt: &oxc_ast::ast::TaggedTemplateExpression<'_>,
    html_tag_ids: &HashSet<String>,
) -> bool {
    matches!(unwrap_parens(&tt.tag), Expression::Identifier(id) if html_tag_ids.contains(id.name.as_str()))
}

fn is_raw_call(call: &CallExpression<'_>, raw_fn_ids: &HashSet<String>) -> bool {
    call.arguments.len() == 1
        && matches!(unwrap_parens(&call.callee), Expression::Identifier(id) if raw_fn_ids.contains(id.name.as_str()))
}

#[allow(clippy::too_many_arguments)]
fn compile_html_tagged_template(
    tt: &oxc_ast::ast::TaggedTemplateExpression<'_>,
    src: &str,
    ctx: &JsxContext,
    safe_raw_vars: &HashSet<&str>,
    env: &HashMap<String, BoundProp>,
    depth: usize,
    visiting: &mut HashSet<String>,
    inlined_components: &mut HashSet<String>,
    chunks: &mut Vec<HtmlChunk>,
) -> Option<()> {
    if depth > 6 {
        return None;
    }
    let tpl = &tt.quasi;
    for (i, quasi) in tpl.quasis.iter().enumerate() {
        let cooked = quasi.value.cooked.as_ref()?.as_str()?;
        if !cooked.is_empty() {
            chunks.push(HtmlChunk::Static(cooked.to_string()));
        }
        if let Some(expr) = tpl.expressions.get(i) {
            let e = unwrap_parens(expr);
            if let Expression::CallExpression(call) = e {
                if is_raw_call(call, &ctx.raw_fn_ids) {
                    let arg = unwrap_parens(call.arguments[0].as_expression()?);
                    if let Expression::StringLiteral(s) = arg {
                        chunks.push(HtmlChunk::Static(s.value.as_str()?.to_string()));
                    } else {
                        let resolved = resolve_expr_with_env(arg, src, env)?;
                        chunks.push(HtmlChunk::DynamicRaw(resolved));
                    }
                    continue;
                }
            }
            compile_child_expr(
                e,
                src,
                ctx,
                safe_raw_vars,
                env,
                depth + 1,
                visiting,
                inlined_components,
                chunks,
            )?;
        }
    }
    Some(())
}

#[allow(clippy::too_many_arguments)]
fn compile_jsx_call(
    call: &CallExpression<'_>,
    src: &str,
    ctx: &JsxContext,
    safe_raw_vars: &HashSet<&str>,
    env: &HashMap<String, BoundProp>,
    depth: usize,
    visiting: &mut HashSet<String>,
    inlined_components: &mut HashSet<String>,
    chunks: &mut Vec<HtmlChunk>,
) -> Option<()> {
    if depth > 6 {
        return None;
    }
    if call.arguments.len() < 2 || call.arguments.len() > 3 {
        return None;
    }
    let tag_expr = unwrap_parens(call.arguments[0].as_expression()?);
    let props_expr = unwrap_parens(call.arguments[1].as_expression()?);

    // Case 1: Fragment (`_jsx(_Fragment, { children: ... })`)
    if let Expression::Identifier(id) = tag_expr {
        if ctx.fragment_ids.contains(id.name.as_str()) {
            let Expression::ObjectExpression(obj) = props_expr else {
                return None;
            };
            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    return None;
                };
                let key = prop_key_name(&p.key)?;
                if key == "children" {
                    compile_child_expr(
                        &p.value,
                        src,
                        ctx,
                        safe_raw_vars,
                        env,
                        depth,
                        visiting,
                        inlined_components,
                        chunks,
                    )?;
                } else if key != "key" {
                    return None;
                }
            }
            return Some(());
        }

        // Case 2: Local synchronous function component inlining
        let comp_name = id.name.as_str();
        if let Some(comp) = ctx.components.get(comp_name) {
            if visiting.contains(comp_name) {
                return None;
            }
            let Expression::ObjectExpression(obj) = props_expr else {
                return None;
            };

            let mut caller_props: HashMap<String, BoundProp> = HashMap::new();
            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    return None;
                };
                let key = prop_key_name(&p.key)?;
                if key == "key" {
                    continue;
                }
                let val_expr = unwrap_parens(&p.value);
                if key == "children" {
                    let mut child_chunks = Vec::new();
                    if compile_child_expr(
                        val_expr,
                        src,
                        ctx,
                        safe_raw_vars,
                        env,
                        depth + 1,
                        visiting,
                        inlined_components,
                        &mut child_chunks,
                    )
                    .is_some()
                    {
                        let compiled_child = finalize_chunks(child_chunks, HashSet::new());
                        caller_props.insert(key, BoundProp::CompiledRawHtml(compiled_child));
                        continue;
                    }
                }
                let resolved_expr = resolve_expr_with_env(val_expr, src, env)?;
                caller_props.insert(key, BoundProp::Expr(resolved_expr));
            }

            let mut comp_env: HashMap<String, BoundProp> = HashMap::new();
            match &comp.param {
                ComponentParam::None => {}
                ComponentParam::SingleIdent(props_ident) => {
                    for (k, v) in caller_props {
                        comp_env.insert(format!("{props_ident}.{k}"), v);
                    }
                }
                ComponentParam::Destructured(bindings) => {
                    for (prop_key, local_name, default_expr) in bindings {
                        if let Some(v) = caller_props.get(prop_key) {
                            comp_env.insert(local_name.clone(), v.clone());
                        } else if let Some(def) = default_expr {
                            comp_env.insert(local_name.clone(), BoundProp::Expr(def.clone()));
                        } else {
                            comp_env.insert(
                                local_name.clone(),
                                BoundProp::Expr("undefined".to_string()),
                            );
                        }
                    }
                }
            }

            if comp.leading_stmts.is_empty() && !comp.is_async {
                visiting.insert(comp_name.to_string());
                let res = compile_jsx_str_into_chunks(
                    &comp.body_expr,
                    ctx,
                    safe_raw_vars,
                    &comp_env,
                    depth + 1,
                    visiting,
                    inlined_components,
                    chunks,
                );
                visiting.remove(comp_name);
                res?;
                inlined_components.insert(comp_name.to_string());
                return Some(());
            }

            // Round 14: Multi-statement (`const` / `await`) and/or `async` JSX component inlining via IIFE
            let mut stmt_parts = Vec::with_capacity(comp.leading_stmts.len());
            for stmt in &comp.leading_stmts {
                match stmt {
                    ComponentStmt::Const { name, init_expr } => {
                        let resolved_init =
                            resolve_expr_str_with_env(init_expr, &comp_env, comp.is_async)?;
                        stmt_parts.push(format!("const {name} = {resolved_init};"));
                        comp_env.remove(name);
                    }
                    ComponentStmt::AwaitExpr(expr_src) => {
                        let resolved_expr =
                            resolve_expr_str_with_env(expr_src, &comp_env, true)?;
                        stmt_parts.push(format!("{resolved_expr};"));
                    }
                }
            }
            let mut inner_chunks = Vec::new();
            visiting.insert(comp_name.to_string());
            let res = compile_jsx_str_into_chunks(
                &comp.body_expr,
                ctx,
                safe_raw_vars,
                &comp_env,
                depth + 1,
                visiting,
                inlined_components,
                &mut inner_chunks,
            );
            visiting.remove(comp_name);
            res?;
            let inner_compiled = finalize_chunks(inner_chunks, HashSet::new());
            let stmts = stmt_parts.join(" ");
            if comp.is_async || inner_compiled.is_async {
                chunks.push(HtmlChunk::AsyncRaw(format!(
                    "(await (async () => {{ {stmts} return {}; }})())",
                    inner_compiled.js_expr
                )));
            } else {
                chunks.push(HtmlChunk::DynamicRaw(format!(
                    "(() => {{ {stmts} return {}; }})()",
                    inner_compiled.js_expr
                )));
            }
            inlined_components.insert(comp_name.to_string());
            return Some(());
        }

        return None;
    }

    // Case 3: Intrinsic HTML tag (`_jsx("div", { ... })`)
    let Expression::StringLiteral(tag_lit) = tag_expr else {
        return None;
    };
    let tag = tag_lit.value.as_str()?;
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }

    let Expression::ObjectExpression(obj) = props_expr else {
        return None;
    };

    chunks.push(HtmlChunk::Static(format!("<{tag}")));

    let mut children_expr: Option<&Expression<'_>> = None;
    let mut dangerous_html: Option<&Expression<'_>> = None;

    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let raw_key = prop_key_name(&p.key)?;
        if raw_key == "children" {
            children_expr = Some(&p.value);
            continue;
        }
        if raw_key == "key" || raw_key == "ref" {
            continue;
        }
        if raw_key == "dangerouslySetInnerHTML" {
            let Expression::ObjectExpression(dobj) = unwrap_parens(&p.value) else {
                return None;
            };
            if dobj.properties.len() != 1 {
                return None;
            }
            let ObjectPropertyKind::ObjectProperty(dp) = &dobj.properties[0] else {
                return None;
            };
            if prop_key_name(&dp.key)?.as_str() != "__html" {
                return None;
            }
            dangerous_html = Some(&dp.value);
            continue;
        }
        if raw_key.starts_with("on") && raw_key.len() > 2 {
            return None;
        }

        let attr_name = if raw_key == "className" {
            "class".to_string()
        } else {
            raw_key
        };

        compile_attr(&attr_name, &p.value, src, safe_raw_vars, env, chunks)?;
    }

    if is_empty_tag(tag) {
        if children_expr.is_some() || dangerous_html.is_some() {
            return None;
        }
        chunks.push(HtmlChunk::Static("/>".to_string()));
        return Some(());
    }

    chunks.push(HtmlChunk::Static(">".to_string()));

    if let Some(d_expr) = dangerous_html {
        let d_expr = unwrap_parens(d_expr);
        if let Expression::StringLiteral(s) = d_expr {
            chunks.push(HtmlChunk::Static(s.value.as_str()?.to_string()));
        } else {
            let resolved = resolve_expr_with_env(d_expr, src, env)?;
            chunks.push(HtmlChunk::DynamicRaw(resolved));
        }
    } else if let Some(c_expr) = children_expr {
        compile_child_expr(
            c_expr,
            src,
            ctx,
            safe_raw_vars,
            env,
            depth,
            visiting,
            inlined_components,
            chunks,
        )?;
    }

    chunks.push(HtmlChunk::Static(format!("</{tag}>")));
    Some(())
}

/// Compile a static `style={{ backgroundColor: "red", padding: 8 }}` object into ` style="..."`.
fn compile_static_style_object(
    obj: &oxc_ast::ast::ObjectExpression<'_>,
    chunks: &mut Vec<HtmlChunk>,
) -> Option<()> {
    let mut decls: Vec<String> = Vec::with_capacity(obj.properties.len());
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let raw_key = prop_key_name(&p.key)?;
        let css_key = camel_to_kebab_css(&raw_key);
        if !is_valid_css_prop_name(&css_key) {
            return None;
        }
        match unwrap_parens(&p.value) {
            Expression::NullLiteral(_) => {}
            Expression::Identifier(id) if id.name.as_str() == "undefined" => {}
            Expression::StringLiteral(s) => {
                let val = s.value.as_str()?;
                if !is_safe_static_css_value(val) {
                    return None;
                }
                decls.push(format!("{css_key}:{val}"));
            }
            Expression::NumericLiteral(n) => {
                let raw = n.raw.as_ref().map(|r| r.as_str()).unwrap_or("");
                if raw.is_empty() {
                    return None;
                }
                if is_unitless_css_prop(&css_key) {
                    decls.push(format!("{css_key}:{raw}"));
                } else {
                    decls.push(format!("{css_key}:{raw}px"));
                }
            }
            _ => return None,
        }
    }
    let css = escape_html_static(&decls.join(";"));
    chunks.push(HtmlChunk::Static(format!(" style=\"{css}\"")));
    Some(())
}

fn compile_attr(
    attr_name: &str,
    val_expr: &Expression<'_>,
    src: &str,
    safe_raw_vars: &HashSet<&str>,
    env: &HashMap<String, BoundProp>,
    chunks: &mut Vec<HtmlChunk>,
) -> Option<()> {
    let val_expr = unwrap_parens(val_expr);

    if let Some(bound) = lookup_bound_prop(val_expr, env) {
        return match bound {
            BoundProp::CompiledRawHtml(_) => None,
            BoundProp::Expr(e_src) => {
                compile_attr_expr_str(attr_name, e_src, safe_raw_vars, chunks)
            }
        };
    }

    match val_expr {
        Expression::NullLiteral(_) => Some(()),
        Expression::Identifier(id) if id.name.as_str() == "undefined" => Some(()),
        Expression::StringLiteral(s) => {
            let escaped = escape_html_static(s.value.as_str()?);
            chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"{escaped}\"")));
            Some(())
        }
        Expression::NumericLiteral(n) => {
            chunks.push(HtmlChunk::Static(format!(
                " {attr_name}=\"{}\"",
                n.raw.as_ref().map(|r| r.as_str()).unwrap_or("")
            )));
            Some(())
        }
        Expression::BooleanLiteral(b) => {
            if is_boolean_attr(attr_name) {
                if b.value {
                    chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"\"")));
                }
            } else {
                let s = if b.value { "true" } else { "false" };
                chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"{s}\"")));
            }
            Some(())
        }
        Expression::ObjectExpression(obj) if attr_name == "style" => {
            compile_static_style_object(obj, chunks)
        }
        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => None,
        _ => {
            if attr_name == "style" || is_boolean_attr(attr_name) {
                return None;
            }
            let resolved = resolve_expr_with_env(val_expr, src, env)?;
            compile_attr_expr_str(attr_name, &resolved, safe_raw_vars, chunks)
        }
    }
}

fn compile_attr_expr_str(
    attr_name: &str,
    expr_src: &str,
    safe_raw_vars: &HashSet<&str>,
    chunks: &mut Vec<HtmlChunk>,
) -> Option<()> {
    let wrapped = format!("({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let e = unwrap_parens(&stmt.expression);
    match e {
        Expression::NullLiteral(_) => return Some(()),
        Expression::Identifier(id) if id.name.as_str() == "undefined" => return Some(()),
        Expression::StringLiteral(s) => {
            let escaped = escape_html_static(s.value.as_str()?);
            chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"{escaped}\"")));
            return Some(());
        }
        Expression::NumericLiteral(n) => {
            chunks.push(HtmlChunk::Static(format!(
                " {attr_name}=\"{}\"",
                n.raw.as_ref().map(|r| r.as_str()).unwrap_or("")
            )));
            return Some(());
        }
        Expression::BooleanLiteral(b) => {
            if is_boolean_attr(attr_name) {
                if b.value {
                    chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"\"")));
                }
            } else {
                let s = if b.value { "true" } else { "false" };
                chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"{s}\"")));
            }
            return Some(());
        }
        Expression::ObjectExpression(obj) if attr_name == "style" => {
            return compile_static_style_object(obj, chunks);
        }
        _ => {}
    }

    if attr_name == "style" || is_boolean_attr(attr_name) {
        return None;
    }

    if is_safe_raw_expr(expr_src, e, safe_raw_vars) {
        chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"")));
        chunks.push(HtmlChunk::DynamicRaw(expr_src.to_string()));
        chunks.push(HtmlChunk::Static("\"".to_string()));
        Some(())
    } else if is_guaranteed_string_expr(expr_src, e) {
        chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"")));
        chunks.push(HtmlChunk::DynamicEscaped(expr_src.to_string()));
        chunks.push(HtmlChunk::Static("\"".to_string()));
        Some(())
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_child_expr(
    expr: &Expression<'_>,
    src: &str,
    ctx: &JsxContext,
    safe_raw_vars: &HashSet<&str>,
    env: &HashMap<String, BoundProp>,
    depth: usize,
    visiting: &mut HashSet<String>,
    inlined_components: &mut HashSet<String>,
    chunks: &mut Vec<HtmlChunk>,
) -> Option<()> {
    let expr = unwrap_parens(expr);

    if let Some(bound) = lookup_bound_prop(expr, env) {
        return match bound {
            BoundProp::CompiledRawHtml(compiled) => {
                chunks.extend(compiled.chunks.clone());
                Some(())
            }
            BoundProp::Expr(e_src) => {
                compile_dynamic_child_str(e_src, safe_raw_vars, chunks);
                Some(())
            }
        };
    }

    match expr {
        Expression::NullLiteral(_) | Expression::BooleanLiteral(_) => Some(()),
        Expression::Identifier(id) if id.name.as_str() == "undefined" => Some(()),
        Expression::StringLiteral(s) => {
            chunks.push(HtmlChunk::Static(escape_html_static(s.value.as_str()?)));
            Some(())
        }
        Expression::NumericLiteral(n) => {
            chunks.push(HtmlChunk::Static(
                n.raw.as_ref().map(|r| r.as_str()).unwrap_or("").to_string(),
            ));
            Some(())
        }
        Expression::ArrayExpression(arr) => {
            for elem in &arr.elements {
                match elem {
                    ArrayExpressionElement::SpreadElement(_) => return None,
                    ArrayExpressionElement::Elision(_) => {}
                    _ => {
                        let e = elem.as_expression()?;
                        compile_child_expr(
                            e,
                            src,
                            ctx,
                            safe_raw_vars,
                            env,
                            depth,
                            visiting,
                            inlined_components,
                            chunks,
                        )?;
                    }
                }
            }
            Some(())
        }
        Expression::TaggedTemplateExpression(tt)
            if is_html_tagged_template(tt, &ctx.html_tag_ids) =>
        {
            compile_html_tagged_template(
                tt,
                src,
                ctx,
                safe_raw_vars,
                env,
                depth + 1,
                visiting,
                inlined_components,
                chunks,
            )
        }
        Expression::CallExpression(call) if is_jsx_call(expr, &ctx.jsx_fns) => compile_jsx_call(
            call,
            src,
            ctx,
            safe_raw_vars,
            env,
            depth,
            visiting,
            inlined_components,
            chunks,
        ),
        // Round 9: Conditional JSX `{cond ? <A/> : <B/>}`
        Expression::ConditionalExpression(cond) => {
            let cond_js = resolve_expr_with_env(&cond.test, src, env)?;
            if let Some(b_val) = parse_boolean_literal_str(&cond_js) {
                let branch = if b_val {
                    &cond.consequent
                } else {
                    &cond.alternate
                };
                return compile_child_expr(
                    branch,
                    src,
                    ctx,
                    safe_raw_vars,
                    env,
                    depth,
                    visiting,
                    inlined_components,
                    chunks,
                );
            }
            let mut cons_chunks = Vec::new();
            compile_child_expr(
                &cond.consequent,
                src,
                ctx,
                safe_raw_vars,
                env,
                depth + 1,
                visiting,
                inlined_components,
                &mut cons_chunks,
            )?;
            let mut alt_chunks = Vec::new();
            compile_child_expr(
                &cond.alternate,
                src,
                ctx,
                safe_raw_vars,
                env,
                depth + 1,
                visiting,
                inlined_components,
                &mut alt_chunks,
            )?;
            chunks.push(HtmlChunk::Conditional {
                cond: cond_js,
                cons: cons_chunks,
                alt: alt_chunks,
            });
            Some(())
        }
        // Round 9-11: Boolean-guaranteed logical AND `{cond && <JSX/>}` (fusible with adjacent ternaries)
        Expression::LogicalExpression(log) if log.operator == LogicalOperator::And => {
            let left_js = resolve_expr_with_env(&log.left, src, env)?;
            if let Some(b_val) = parse_boolean_literal_str(&left_js) {
                if !b_val {
                    return Some(());
                }
                return compile_child_expr(
                    &log.right,
                    src,
                    ctx,
                    safe_raw_vars,
                    env,
                    depth,
                    visiting,
                    inlined_components,
                    chunks,
                );
            }
            if is_guaranteed_boolean_expr_str(&left_js) {
                let mut right_chunks = Vec::new();
                compile_child_expr(
                    &log.right,
                    src,
                    ctx,
                    safe_raw_vars,
                    env,
                    depth + 1,
                    visiting,
                    inlined_components,
                    &mut right_chunks,
                )?;
                chunks.push(HtmlChunk::Conditional {
                    cond: left_js,
                    cons: right_chunks,
                    alt: Vec::new(),
                });
                return Some(());
            }
            // Non-boolean left (could be `0` which renders `"0"` in Hono) -> fallback if right is JSX
            if contains_jsx_expr(&log.right, &ctx.jsx_fns) {
                return None;
            }
            let resolved = resolve_expr_with_env(expr, src, env)?;
            compile_dynamic_child_str(&resolved, safe_raw_vars, chunks);
            Some(())
        }
        // Round 9: List rendering `arr.map((item, idx?) => <JSX/>)` -> `__pyris_hmap(arr, ...)`
        Expression::CallExpression(call) => {
            if let Some(hmap_expr) = try_compile_jsx_map_call(
                call,
                src,
                ctx,
                safe_raw_vars,
                env,
                depth,
                visiting,
                inlined_components,
            ) {
                chunks.push(HtmlChunk::DynamicRaw(hmap_expr));
                return Some(());
            }
            let resolved = resolve_expr_with_env(expr, src, env)?;
            compile_dynamic_child_str(&resolved, safe_raw_vars, chunks);
            Some(())
        }
        _ => {
            let resolved = resolve_expr_with_env(expr, src, env)?;
            compile_dynamic_child_str(&resolved, safe_raw_vars, chunks);
            Some(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_compile_jsx_map_call(
    call: &CallExpression<'_>,
    src: &str,
    ctx: &JsxContext,
    safe_raw_vars: &HashSet<&str>,
    env: &HashMap<String, BoundProp>,
    depth: usize,
    visiting: &mut HashSet<String>,
    inlined_components: &mut HashSet<String>,
) -> Option<String> {
    let Expression::StaticMemberExpression(mem) = &call.callee else {
        return None;
    };
    if mem.property.name.as_str() != "map" || call.arguments.len() != 1 {
        return None;
    }
    let Expression::ArrowFunctionExpression(arrow) =
        unwrap_parens(call.arguments[0].as_expression()?)
    else {
        return None;
    };
    if arrow.r#async || arrow.params.rest.is_some() || arrow.params.items.len() > 2 {
        return None;
    }

    // Collect loop parameter identifiers so they shadow any outer `env` bindings
    let mut param_names: Vec<String> = Vec::with_capacity(arrow.params.items.len());
    for item in &arrow.params.items {
        let BindingPattern::BindingIdentifier(id) = &item.pattern else {
            return None;
        };
        param_names.push(id.name.as_str().to_string());
    }

    let body_expr = extract_single_return_arrow(&arrow.body)?;
    let is_jsx_body = is_jsx_call(body_expr, &ctx.jsx_fns);
    let is_html_body = matches!(
        body_expr,
        Expression::TaggedTemplateExpression(tt) if is_html_tagged_template(tt, &ctx.html_tag_ids)
    );
    if !is_jsx_body && !is_html_body {
        return None;
    }

    let arr_js = resolve_expr_with_env(&mem.object, src, env)?;
    let mut inner_env = env.clone();
    for p in &param_names {
        inner_env.remove(p);
    }
    let mut inner_safe_raw_vars: HashSet<&str> = safe_raw_vars.clone();
    // 2nd parameter of Array.prototype.map is guaranteed to be a non-negative integer index.
    if let Some(idx_param) = param_names.get(1) {
        inner_safe_raw_vars.insert(idx_param.as_str());
    }

    let mut body_chunks = Vec::new();
    if let Expression::CallExpression(jsx_call) = body_expr {
        compile_jsx_call(
            jsx_call,
            src,
            ctx,
            &inner_safe_raw_vars,
            &inner_env,
            depth + 1,
            visiting,
            inlined_components,
            &mut body_chunks,
        )?;
    } else if let Expression::TaggedTemplateExpression(tt) = body_expr {
        compile_html_tagged_template(
            tt,
            src,
            ctx,
            &inner_safe_raw_vars,
            &inner_env,
            depth + 1,
            visiting,
            inlined_components,
            &mut body_chunks,
        )?;
    } else {
        return None;
    }
    let compiled_body = finalize_chunks(body_chunks, HashSet::new());
    if compiled_body.is_async {
        return None;
    }
    let params_str = param_names.join(", ");
    Some(format!(
        "__pyris_hmap({arr_js}, ({params_str}) => {})",
        compiled_body.js_expr
    ))
}


fn compile_dynamic_child_str(
    expr_src: &str,
    safe_raw_vars: &HashSet<&str>,
    chunks: &mut Vec<HtmlChunk>,
) {
    let wrapped = format!("({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if parsed.diagnostics.is_empty() && parsed.program.body.len() == 1 {
        if let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] {
            let e = unwrap_parens(&stmt.expression);
            match e {
                Expression::NullLiteral(_) | Expression::BooleanLiteral(_) => return,
                Expression::Identifier(id) if id.name.as_str() == "undefined" => return,
                Expression::StringLiteral(s) => {
                    if let Some(st) = s.value.as_str() {
                        chunks.push(HtmlChunk::Static(escape_html_static(st)));
                        return;
                    }
                }
                Expression::NumericLiteral(n) => {
                    chunks.push(HtmlChunk::Static(
                        n.raw.as_ref().map(|r| r.as_str()).unwrap_or("").to_string(),
                    ));
                    return;
                }
                _ => {
                    if is_safe_raw_expr(expr_src, e, safe_raw_vars) {
                        chunks.push(HtmlChunk::DynamicRaw(expr_src.to_string()));
                        return;
                    }
                    if is_guaranteed_string_expr(expr_src, e) {
                        chunks.push(HtmlChunk::DynamicEscaped(expr_src.to_string()));
                        return;
                    }
                }
            }
        }
    }
    chunks.push(HtmlChunk::DynamicChild(expr_src.to_string()));
}
