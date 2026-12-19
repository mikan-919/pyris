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
    if depth > 24 {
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
    if depth > 24 {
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

            enum PropItem {
                Explicit(String, BoundProp),
                Spread(String),
            }

            let mut prop_items: Vec<PropItem> = Vec::with_capacity(obj.properties.len());
            let mut has_dynamic_spread = false;
            for prop in &obj.properties {
                match prop {
                    ObjectPropertyKind::ObjectProperty(p) => {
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
                                prop_items.push(PropItem::Explicit(
                                    key,
                                    BoundProp::CompiledRawHtml(compiled_child),
                                ));
                                continue;
                            }
                        }
                        let resolved_expr = resolve_expr_with_env(val_expr, src, env)?;
                        prop_items.push(PropItem::Explicit(key, BoundProp::Expr(resolved_expr)));
                    }
                    ObjectPropertyKind::SpreadProperty(sp) => {
                        let sp_arg = unwrap_parens(&sp.argument);
                        // Flatten inline object literal spreads (`<Comp {...{ a: 1 }} />`) statically
                        if let Expression::ObjectExpression(inner_obj) = sp_arg {
                            for inner_prop in &inner_obj.properties {
                                let ObjectPropertyKind::ObjectProperty(ip) = inner_prop else {
                                    let resolved_spread = resolve_expr_with_env(sp_arg, src, env)?;
                                    prop_items.push(PropItem::Spread(resolved_spread));
                                    has_dynamic_spread = true;
                                    break;
                                };
                                let key = prop_key_name(&ip.key)?;
                                if key == "key" {
                                    continue;
                                }
                                let resolved_expr =
                                    resolve_expr_with_env(unwrap_parens(&ip.value), src, env)?;
                                prop_items
                                    .push(PropItem::Explicit(key, BoundProp::Expr(resolved_expr)));
                            }
                        } else {
                            let resolved_spread = resolve_expr_with_env(sp_arg, src, env)?;
                            prop_items.push(PropItem::Spread(resolved_spread));
                            has_dynamic_spread = true;
                        }
                    }
                    ObjectPropertyKind::MethodProperty(_) => return None,
                }
            }

            let mut comp_env: HashMap<String, BoundProp> = HashMap::new();
            let mut stmt_parts: Vec<String> = Vec::new();

            if !has_dynamic_spread {
                let mut caller_props: HashMap<String, BoundProp> = HashMap::new();
                for item in prop_items {
                    if let PropItem::Explicit(k, v) = item {
                        caller_props.insert(k, v);
                    }
                }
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
            } else {
                // Round 17: Dynamic spread props (`<Comp {...props} />`) with single-eval spread bindings
                // Round 54: Reuse simple non-shadowed identifier directly without `const __sp0_0 = (props);`
                let mut bound_names: HashSet<&str> = HashSet::new();
                match &comp.param {
                    ComponentParam::None => {}
                    ComponentParam::SingleIdent(p) => {
                        bound_names.insert(p.as_str());
                    }
                    ComponentParam::Destructured(bindings) => {
                        for (_, local_name, _) in bindings {
                            bound_names.insert(local_name.as_str());
                        }
                    }
                }
                let mut spread_vars: Vec<(usize, String)> = Vec::new();
                for (idx, item) in prop_items.iter().enumerate() {
                    if let PropItem::Spread(expr) = item {
                        let trimmed = expr.trim();
                        let is_simple_ident = !trimmed.is_empty()
                            && !trimmed.as_bytes()[0].is_ascii_digit()
                            && trimmed
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$');
                        if is_simple_ident && !bound_names.contains(trimmed) {
                            spread_vars.push((idx, trimmed.to_string()));
                        } else {
                            let var_name = format!("__sp{depth}_{}", spread_vars.len());
                            stmt_parts.push(format!("const {var_name} = ({expr});"));
                            spread_vars.push((idx, var_name));
                        }
                    }
                }
                let last_spread_idx = spread_vars.last().map(|(i, _)| *i).unwrap_or(0);
                match &comp.param {
                    ComponentParam::None => {}
                    ComponentParam::SingleIdent(props_ident) => {
                        let mut obj_fields: Vec<String> = Vec::new();
                        let mut spread_cursor = 0usize;
                        let mut trailing_children: Option<BoundProp> = None;
                        for (idx, item) in prop_items.iter().enumerate() {
                            match item {
                                PropItem::Spread(_) => {
                                    let var_name = &spread_vars[spread_cursor].1;
                                    spread_cursor += 1;
                                    obj_fields.push(format!("...{var_name}"));
                                }
                                PropItem::Explicit(k, BoundProp::Expr(e) | BoundProp::LocalString(e)) => {
                                    obj_fields.push(format!("{k:?}: ({e})"));
                                }
                                PropItem::Explicit(k, BoundProp::CompiledRawHtml(ch)) => {
                                    if k == "children" && idx > last_spread_idx {
                                        trailing_children =
                                            Some(BoundProp::CompiledRawHtml(ch.clone()));
                                    } else {
                                        return None;
                                    }
                                }
                            }
                        }
                        stmt_parts.push(format!(
                            "const {props_ident} = {{ {} }};",
                            obj_fields.join(", ")
                        ));
                        if let Some(ch) = trailing_children {
                            comp_env.insert(format!("{props_ident}.children"), ch);
                        }
                    }
                    ComponentParam::Destructured(bindings) => {
                        for (prop_key, local_name, default_expr) in bindings {
                            // Find latest explicit assignment for `prop_key`
                            let last_explicit = prop_items.iter().enumerate().rev().find_map(
                                |(idx, item)| match item {
                                    PropItem::Explicit(k, v) if k == prop_key => Some((idx, v)),
                                    _ => None,
                                },
                            );
                            if let Some((exp_idx, exp_val)) = last_explicit {
                                if exp_idx > last_spread_idx {
                                    // Explicit prop appears AFTER all spreads -> static bind!
                                    comp_env.insert(local_name.clone(), exp_val.clone());
                                    continue;
                                }
                            }
                            // Otherwise build lookup from spreads after any earlier explicit prop
                            let base_expr = match last_explicit {
                                Some((_, BoundProp::Expr(e) | BoundProp::LocalString(e))) => Some((last_explicit.unwrap().0, e.clone())),
                                Some((_, BoundProp::CompiledRawHtml(_))) => return None,
                                None => None,
                            };
                            let relevant_spreads: Vec<&String> = spread_vars
                                .iter()
                                .filter(|(sp_idx, _)| base_expr.as_ref().is_none_or(|(ei, _)| sp_idx > ei))
                                .map(|(_, v)| v)
                                .collect();
                            let lookup_expr = if base_expr.is_none() && relevant_spreads.len() == 1
                            {
                                format!("{}?.[{prop_key:?}]", relevant_spreads[0])
                            } else {
                                let mut acc = base_expr
                                    .map(|(_, e)| format!("({e})"))
                                    .unwrap_or_else(|| "undefined".to_string());
                                for sp_var in relevant_spreads {
                                    acc = format!(
                                        "({sp_var} != null && Object.prototype.hasOwnProperty.call({sp_var}, {prop_key:?}) ? {sp_var}[{prop_key:?}] : {acc})"
                                    );
                                }
                                acc
                            };
                            if let Some(def) = default_expr {
                                let tmp = format!("__v{depth}_{local_name}");
                                if super::is_simple_atomic_js_expr(def) {
                                    stmt_parts.push(format!(
                                        "const {tmp} = {lookup_expr}; const {local_name} = {tmp} !== undefined ? {tmp} : {def};"
                                    ));
                                } else {
                                    stmt_parts.push(format!(
                                        "const {tmp} = {lookup_expr}; const {local_name} = {tmp} !== undefined ? {tmp} : ({def});"
                                    ));
                                }
                            } else {
                                stmt_parts.push(format!("const {local_name} = {lookup_expr};"));
                            }
                        }
                    }
                }
            }

            if !has_dynamic_spread && comp.leading_stmts.is_empty() && !comp.is_async {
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

            // Round 14 + Round 17: Multi-statement (`const` / `await` / early `if` return),
            // dynamic spread props, and/or `async` JSX component inlining via IIFE
            let mut any_async = comp.is_async;
            for stmt in &comp.leading_stmts {
                match stmt {
                    ComponentStmt::Const { name, init_expr } => {
                        let resolved_init =
                            resolve_expr_str_with_env(init_expr, &comp_env, comp.is_async)?;
                        if let Some(folded) = try_fold_const_ascii_string_expr(&resolved_init) {
                            comp_env.insert(name.clone(), BoundProp::Expr(folded));
                        } else {
                            stmt_parts.push(format!("const {name} = {resolved_init};"));
                            if crate::jsx_aot::env::is_guaranteed_string_expr_str(&resolved_init) {
                                comp_env.insert(name.clone(), BoundProp::LocalString(name.clone()));
                            } else {
                                comp_env.remove(name);
                            }
                        }
                    }
                    ComponentStmt::AwaitExpr(expr_src) => {
                        let resolved_expr =
                            resolve_expr_str_with_env(expr_src, &comp_env, true)?;
                        stmt_parts.push(format!("{resolved_expr};"));
                    }
                    ComponentStmt::IfReturn {
                        cond_expr,
                        ret_expr,
                    } => {
                        let resolved_cond =
                            resolve_expr_str_with_env(cond_expr, &comp_env, comp.is_async)?;
                        let trimmed_ret = ret_expr.trim();
                        let ret_js = if matches!(
                            trimmed_ret,
                            "null" | "false" | "true" | "undefined"
                        ) {
                            "\"\"".to_string()
                        } else if (trimmed_ret.starts_with('"') && trimmed_ret.ends_with('"'))
                            || (trimmed_ret.starts_with('\'') && trimmed_ret.ends_with('\''))
                        {
                            let mut er_chunks = Vec::new();
                            compile_dynamic_child_str(trimmed_ret, safe_raw_vars, &mut er_chunks);
                            finalize_chunks(er_chunks, HashSet::new()).js_expr
                        } else {
                            let mut er_chunks = Vec::new();
                            visiting.insert(comp_name.to_string());
                            let er_res = compile_jsx_str_into_chunks(
                                ret_expr,
                                ctx,
                                safe_raw_vars,
                                &comp_env,
                                depth + 1,
                                visiting,
                                inlined_components,
                                &mut er_chunks,
                            );
                            visiting.remove(comp_name);
                            er_res?;
                            let er_compiled = finalize_chunks(er_chunks, HashSet::new());
                            if er_compiled.is_async {
                                any_async = true;
                            }
                            er_compiled.js_expr
                        };
                        stmt_parts.push(format!("if ({resolved_cond}) return {ret_js};"));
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
            if stmt_parts.is_empty() && !any_async {
                chunks.extend(inner_chunks);
                inlined_components.insert(comp_name.to_string());
                return Some(());
            }
            let inner_compiled = finalize_chunks(inner_chunks, HashSet::new());
            let stmts = stmt_parts.join(" ");
            if any_async || inner_compiled.is_async {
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
            BoundProp::LocalString(name) => {
                if attr_name == "style" || is_boolean_attr(attr_name) {
                    return None;
                }
                chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"")));
                chunks.push(HtmlChunk::DynamicEscaped(name.clone()));
                chunks.push(HtmlChunk::Static("\"".to_string()));
                Some(())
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
        chunks.push(HtmlChunk::DynamicRaw(format!(
            "__pyris_hattr({attr_name:?}, {expr_src})"
        )));
        Some(())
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
            BoundProp::LocalString(name) => {
                chunks.push(HtmlChunk::DynamicEscaped(name.clone()));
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
            if is_raw_call(call, &ctx.raw_fn_ids) {
                let arg = unwrap_parens(call.arguments[0].as_expression()?);
                if let Expression::StringLiteral(s) = arg {
                    chunks.push(HtmlChunk::Static(s.value.as_str()?.to_string()));
                } else {
                    let resolved = resolve_expr_with_env(arg, src, env)?;
                    chunks.push(HtmlChunk::DynamicRaw(resolved));
                }
                return Some(());
            }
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

    // Round 17: Detect `items.filter(pred).map(fn)` and fuse into a single zero-allocation loop!
    let mut fused_filter: Option<(String, Vec<String>, String)> = None;
    if param_names.len() <= 1 {
        if let Expression::CallExpression(filter_call) = unwrap_parens(&mem.object) {
            if let Expression::StaticMemberExpression(f_mem) = &filter_call.callee {
                if f_mem.property.name.as_str() == "filter" && filter_call.arguments.len() == 1 {
                    if let Some(Expression::ArrowFunctionExpression(f_arrow)) = filter_call
                        .arguments[0]
                        .as_expression()
                        .map(unwrap_parens)
                    {
                        if !f_arrow.r#async
                            && f_arrow.params.rest.is_none()
                            && !f_arrow.params.items.is_empty()
                            && f_arrow.params.items.len() <= 2
                        {
                            let mut f_params = Vec::with_capacity(f_arrow.params.items.len());
                            let mut all_ident = true;
                            for item in &f_arrow.params.items {
                                if let BindingPattern::BindingIdentifier(id) = &item.pattern {
                                    f_params.push(id.name.as_str().to_string());
                                } else {
                                    all_ident = false;
                                    break;
                                }
                            }
                            if all_ident {
                                if let Some(pred_expr) = extract_single_return_arrow(&f_arrow.body)
                                {
                                    if let Some(base_arr_js) =
                                        resolve_expr_with_env(&f_mem.object, src, env)
                                    {
                                        // Use map's item param name if present, else filter's item param name
                                        let loop_item = param_names
                                            .first()
                                            .cloned()
                                            .unwrap_or_else(|| f_params[0].clone());
                                        let mut loop_params = vec![loop_item.clone()];
                                        let mut f_env = env.clone();
                                        if f_params[0] != loop_item {
                                            f_env.insert(
                                                f_params[0].clone(),
                                                BoundProp::Expr(loop_item.clone()),
                                            );
                                        } else {
                                            f_env.remove(&f_params[0]);
                                        }
                                        if let Some(f_idx) = f_params.get(1) {
                                            // Avoid colliding with loop_item
                                            let idx_name = if f_idx == &loop_item {
                                                "__fidx".to_string()
                                            } else {
                                                f_idx.clone()
                                            };
                                            if &idx_name != f_idx {
                                                f_env.insert(
                                                    f_idx.clone(),
                                                    BoundProp::Expr(idx_name.clone()),
                                                );
                                            } else {
                                                f_env.remove(f_idx);
                                            }
                                            loop_params.push(idx_name);
                                        }
                                        if let Some(pred_js) =
                                            resolve_expr_with_env(pred_expr, src, &f_env)
                                        {
                                            fused_filter =
                                                Some((base_arr_js, loop_params, pred_js));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let arr_js = if let Some((ref base_arr, _, _)) = fused_filter {
        base_arr.clone()
    } else {
        resolve_expr_with_env(&mem.object, src, env)?
    };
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
    if let Some((_, loop_params, pred_js)) = fused_filter {
        let params_str = loop_params.join(", ");
        return Some(format!(
            "__pyris_hmap({arr_js}, ({params_str}) => (({pred_js}) ? ({}) : \"\"))",
            compiled_body.js_expr
        ));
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

/// Fold pure ASCII string literals and zero-arg pure string methods
/// (`.toUpperCase()`, `.toLowerCase()`, `.trim()`, `.trimStart()`, `.trimEnd()`, `.toString()`)
/// at compile time so `const` bindings in JSX components can be propagated without an IIFE.
fn try_fold_const_ascii_string_expr(expr_src: &str) -> Option<String> {
    let wrapped = format!("({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(es) = &parsed.program.body[0] else {
        return None;
    };
    let mut e = &es.expression;
    while let Expression::ParenthesizedExpression(p) = e {
        e = &p.expression;
    }
    match e {
        Expression::StringLiteral(s) => Some(format!("{:?}", s.value.as_str()?)),
        Expression::CallExpression(call) if call.arguments.is_empty() => {
            let Expression::StaticMemberExpression(mem) = &call.callee else {
                return None;
            };
            let mut obj = &mem.object;
            while let Expression::ParenthesizedExpression(p) = obj {
                obj = &p.expression;
            }
            let Expression::StringLiteral(s) = obj else {
                return None;
            };
            let raw = s.value.as_str()?;
            if !raw.is_ascii() {
                return None;
            }
            let folded = match mem.property.name.as_str() {
                "toUpperCase" => raw.to_ascii_uppercase(),
                "toLowerCase" => raw.to_ascii_lowercase(),
                "trim" => raw.trim().to_string(),
                "trimStart" => raw.trim_start().to_string(),
                "trimEnd" => raw.trim_end().to_string(),
                "toString" => raw.to_string(),
                _ => return None,
            };
            Some(format!("{folded:?}"))
        }
        _ => None,
    }
}
