//! `hono/jsx-renderer` and custom `c.setRenderer()` middleware extraction and HTML wrapping.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrowFunctionBody, BindingPattern, Expression, ObjectPropertyKind, Statement,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use super::compiler::compile_jsx_str_into_chunks;
use super::discovery::{extract_component_param, extract_single_return_arrow};
use super::env::{is_jsx_call, prop_key_name, unwrap_parens};
use super::{
    BoundProp, CompiledHtml, ComponentParam, HtmlChunk, JsxContext, JsxRendererMw, RendererKind,
    finalize_chunks,
};

pub fn extract_jsx_renderer_middleware(js_code: &str, ctx: &JsxContext) -> Option<JsxRendererMw> {
    if let Some(r) = extract_official_jsx_renderer(js_code, ctx) {
        return Some(r);
    }
    extract_custom_set_renderer(js_code)
}

fn extract_official_jsx_renderer(js_code: &str, ctx: &JsxContext) -> Option<JsxRendererMw> {
    if ctx.jsx_renderer_ids.is_empty() || ctx.jsx_fns.is_empty() {
        return None;
    }
    let wrapped = format!("({js_code});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let Expression::CallExpression(call) = unwrap_parens(&stmt.expression) else {
        return None;
    };
    let Expression::Identifier(callee) = &call.callee else {
        return None;
    };
    if !ctx.jsx_renderer_ids.contains(callee.name.as_str()) {
        return None;
    }
    if call.arguments.is_empty() || call.arguments.len() > 2 {
        return None;
    }

    let mut doc_type = "<!DOCTYPE html>".to_string();
    if call.arguments.len() == 2 {
        let Some(Expression::ObjectExpression(obj)) = call.arguments[1].as_expression() else {
            return None;
        };
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return None;
            };
            let key = prop_key_name(&p.key)?;
            match key.as_str() {
                "docType" => match unwrap_parens(&p.value) {
                    Expression::BooleanLiteral(b) => {
                        doc_type = if b.value {
                            "<!DOCTYPE html>".to_string()
                        } else {
                            String::new()
                        };
                    }
                    Expression::StringLiteral(s) => {
                        doc_type = s.value.as_str()?.to_string();
                    }
                    _ => return None,
                },
                "stream" => match unwrap_parens(&p.value) {
                    Expression::BooleanLiteral(b) if !b.value => {}
                    _ => return None,
                },
                _ => return None,
            }
        }
    }

    let layout_arg = call.arguments[0].as_expression()?;
    let Expression::ArrowFunctionExpression(arrow) = unwrap_parens(layout_arg) else {
        return None;
    };
    if arrow.r#async || arrow.params.rest.is_some() || arrow.params.items.len() != 1 {
        return None;
    }
    let ComponentParam::Destructured(bindings) =
        extract_component_param(&arrow.params.items[0].pattern, &wrapped)?
    else {
        return None;
    };
    // Disallow `Layout` prop (nested layout chaining)
    if bindings.iter().any(|(k, _, _)| k == "Layout") {
        return None;
    }
    if !bindings.iter().any(|(k, _, _)| k == "children") {
        return None;
    }
    let body_expr_node = extract_single_return_arrow(&arrow.body)?;
    if !is_jsx_call(body_expr_node, &ctx.jsx_fns) {
        return None;
    }
    let span = body_expr_node.span();
    let body_expr = wrapped[span.start as usize..span.end as usize].to_string();

    let probe = JsxRendererMw {
        kind: RendererKind::JsxLayout {
            doc_type,
            bindings,
            body_expr,
        },
    };
    let dummy_body = CompiledHtml::from_static_js_literal("\"\"".to_string());
    probe.fuse_with_body(&dummy_body, &HashMap::new(), ctx, &HashSet::new())?;
    Some(probe)
}

/// Detect `async (c, next) => { c.setRenderer((content) => c.html(\`prefix${content}suffix\`)); await next(); }`
/// (or sync `(c, next) => { c.setRenderer(...); return next(); }`).
fn extract_custom_set_renderer(js_code: &str) -> Option<JsxRendererMw> {
    let wrapped = format!("({js_code});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let Expression::ArrowFunctionExpression(arrow) = unwrap_parens(&stmt.expression) else {
        return None;
    };
    if arrow.params.items.len() != 2 {
        return None;
    }
    let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
        return None;
    };
    let BindingPattern::BindingIdentifier(next_id) = &arrow.params.items[1].pattern else {
        return None;
    };
    let c_name = c_id.name.as_str();
    let next_name = next_id.name.as_str();

    let ArrowFunctionBody::FunctionBody(fb) = &arrow.body else {
        return None;
    };
    if fb.statements.len() != 2 {
        return None;
    }

    // Statement 1: `c.setRenderer((content) => c.html(`prefix${content}suffix`))`
    let Statement::ExpressionStatement(es1) = &fb.statements[0] else {
        return None;
    };
    let Expression::CallExpression(set_call) = unwrap_parens(&es1.expression) else {
        return None;
    };
    let Expression::StaticMemberExpression(set_mem) = &set_call.callee else {
        return None;
    };
    if !matches!(&set_mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
        || set_mem.property.name.as_str() != "setRenderer"
        || set_call.arguments.len() != 1
    {
        return None;
    }

    // Statement 2: `await next();` or `return next();`
    let is_valid_next = match &fb.statements[1] {
        Statement::ExpressionStatement(es2) => match unwrap_parens(&es2.expression) {
            Expression::AwaitExpression(aw) => {
                matches!(unwrap_parens(&aw.argument), Expression::CallExpression(nc) if matches!(&nc.callee, Expression::Identifier(id) if id.name.as_str() == next_name) && nc.arguments.is_empty())
            }
            _ => false,
        },
        Statement::ReturnStatement(rs2) => rs2.argument.as_ref().is_some_and(|arg| {
            matches!(unwrap_parens(arg), Expression::CallExpression(nc) if matches!(&nc.callee, Expression::Identifier(id) if id.name.as_str() == next_name) && nc.arguments.is_empty())
        }),
        _ => false,
    };
    if !is_valid_next {
        return None;
    }

    // Parse renderer callback `(content) => c.html(`prefix${content}suffix`)`
    let Expression::ArrowFunctionExpression(cb) =
        unwrap_parens(set_call.arguments[0].as_expression()?)
    else {
        return None;
    };
    if cb.r#async || cb.params.items.len() != 1 {
        return None;
    }
    let BindingPattern::BindingIdentifier(content_id) = &cb.params.items[0].pattern else {
        return None;
    };
    let content_name = content_id.name.as_str();
    let ret_expr = extract_single_return_arrow(&cb.body)?;
    let Expression::CallExpression(html_call) = ret_expr else {
        return None;
    };
    let Expression::StaticMemberExpression(html_mem) = &html_call.callee else {
        return None;
    };
    if !matches!(&html_mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
        || html_mem.property.name.as_str() != "html"
        || html_call.arguments.len() != 1
    {
        return None;
    }
    let Expression::TemplateLiteral(tpl) =
        unwrap_parens(html_call.arguments[0].as_expression()?)
    else {
        return None;
    };
    if tpl.expressions.len() != 1 || tpl.quasis.len() != 2 {
        return None;
    }
    if !matches!(unwrap_parens(&tpl.expressions[0]), Expression::Identifier(id) if id.name.as_str() == content_name)
    {
        return None;
    }
    let prefix = tpl.quasis[0]
        .value
        .cooked
        .as_ref()
        .and_then(|s| s.as_str())?
        .to_string();
    let suffix = tpl.quasis[1]
        .value
        .cooked
        .as_ref()
        .and_then(|s| s.as_str())?
        .to_string();

    Some(JsxRendererMw {
        kind: RendererKind::CustomTemplate { prefix, suffix },
    })
}

impl JsxRendererMw {
    /// Fuse this renderer layout with an already-compiled HTML body expression and optional render props.
    pub fn fuse_with_body(
        &self,
        body: &CompiledHtml,
        extra_props: &HashMap<String, String>,
        ctx: &JsxContext,
        safe_raw_vars: &HashSet<&str>,
    ) -> Option<CompiledHtml> {
        match &self.kind {
            RendererKind::CustomTemplate { prefix, suffix } => {
                if !extra_props.is_empty() {
                    return None;
                }
                let mut chunks = Vec::with_capacity(body.chunks.len() + 2);
                if !prefix.is_empty() {
                    chunks.push(HtmlChunk::Static(prefix.clone()));
                }
                chunks.extend(body.chunks.clone());
                if !suffix.is_empty() {
                    chunks.push(HtmlChunk::Static(suffix.clone()));
                }
                Some(finalize_chunks(chunks, body.inlined_components.clone()))
            }
            RendererKind::JsxLayout {
                doc_type,
                bindings,
                body_expr,
            } => {
                let mut chunks: Vec<HtmlChunk> = Vec::new();
                if !doc_type.is_empty() {
                    chunks.push(HtmlChunk::Static(doc_type.clone()));
                }

                let mut env: HashMap<String, BoundProp> = HashMap::new();
                for (prop_key, local_name, default_expr) in bindings {
                    if prop_key == "children" {
                        env.insert(local_name.clone(), BoundProp::CompiledRawHtml(body.clone()));
                    } else if let Some(val_src) = extra_props.get(prop_key) {
                        env.insert(local_name.clone(), BoundProp::Expr(val_src.clone()));
                    } else if let Some(def) = default_expr {
                        env.insert(local_name.clone(), BoundProp::Expr(def.clone()));
                    } else {
                        env.insert(
                            local_name.clone(),
                            BoundProp::Expr("undefined".to_string()),
                        );
                    }
                }

                let mut visiting = HashSet::new();
                let mut inlined_components = body.inlined_components.clone();
                compile_jsx_str_into_chunks(
                    body_expr,
                    ctx,
                    safe_raw_vars,
                    &env,
                    0,
                    &mut visiting,
                    &mut inlined_components,
                    &mut chunks,
                )?;

                Some(finalize_chunks(chunks, inlined_components))
            }
        }
    }
}
