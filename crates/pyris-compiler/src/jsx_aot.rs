//! Ahead-of-time JSX-to-HTML compiler for `hono/jsx` and `hono/jsx-renderer`.
//!
//! Compiles `_jsx(...)` / `_jsxs(...)` trees (including local synchronous function
//! components and `jsxRenderer` layouts) directly into static HTML string literals
//! or zero-allocation string concatenation expressions, preserving 100% Hono v5
//! escaping, void-element, and boolean-attribute parity.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrayExpressionElement, ArrowFunctionBody, BindingPattern, CallExpression,
    Expression, ImportDeclarationSpecifier, ModuleExportName, ObjectPropertyKind, PropertyKey,
    Statement,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::AppIR;

/// Hono v5 `emptyTags` (void elements rendered as `<tag .../>`).
const EMPTY_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "keygen", "link", "meta", "param",
    "source", "track", "wbr",
];

/// Hono v5 `booleanAttributes` (`true` -> `attr=""`, `false` -> omitted).
const BOOLEAN_ATTRS: &[&str] = &[
    "allowfullscreen",
    "async",
    "autofocus",
    "autoplay",
    "checked",
    "controls",
    "default",
    "defer",
    "disabled",
    "download",
    "formnovalidate",
    "hidden",
    "inert",
    "ismap",
    "itemscope",
    "loop",
    "multiple",
    "muted",
    "nomodule",
    "novalidate",
    "open",
    "playsinline",
    "readonly",
    "required",
    "reversed",
    "selected",
    "shadowrootclonable",
    "shadowrootdelegatesfocus",
    "shadowrootserializable",
];

fn is_empty_tag(tag: &str) -> bool {
    EMPTY_TAGS.contains(&tag)
}

fn is_boolean_attr(attr: &str) -> bool {
    BOOLEAN_ATTRS.contains(&attr)
}

/// Escape static HTML text / attribute value identically to Hono v5 (`& < > " '`).
pub fn escape_html_static(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Parameter binding shape of a local synchronous JSX component.
#[derive(Debug, Clone)]
pub enum ComponentParam {
    /// `() => <...>`
    None,
    /// `(props) => <...>`
    SingleIdent(String),
    /// `({ a, b: localB, c = defaultExpr }) => <...>`
    Destructured(Vec<(String, String, Option<String>)>),
}

/// A local synchronous function component eligible for AOT inlining.
#[derive(Debug, Clone)]
pub struct LocalComponent {
    pub name: String,
    pub param: ComponentParam,
    /// Raw JS expression of the returned JSX tree.
    pub body_expr: String,
    /// Index into `app.passthrough_stmts` where this component was declared.
    pub stmt_index: usize,
}

/// Extracted JSX runtime bindings & local components for an `AppIR`.
#[derive(Debug, Default, Clone)]
pub struct JsxContext {
    pub jsx_fns: HashSet<String>,
    pub fragment_ids: HashSet<String>,
    pub jsx_renderer_ids: HashSet<String>,
    pub components: HashMap<String, LocalComponent>,
}

/// Result of AOT-compiling a JSX expression into a JS string expression.
#[derive(Debug, Clone)]
pub struct CompiledHtml {
    /// Guaranteed-string JavaScript expression (e.g. `"<h1>Hi</h1>"` or `"<h1>" + __pyris_hesc(x) + "</h1>"`).
    pub js_expr: String,
    /// True if `js_expr` is a single compile-time string literal.
    pub is_static: bool,
    /// Whether `__pyris_hesc` helper is referenced.
    pub needs_hesc: bool,
    /// Whether `__pyris_hchild` helper is referenced.
    pub needs_hchild: bool,
    /// Local component names that were inlined during this compilation.
    pub inlined_components: HashSet<String>,
    /// Underlying merged chunks for seamless layout/children fusion without nested parens.
    chunks: Vec<HtmlChunk>,
}

impl CompiledHtml {
    /// Create a `CompiledHtml` directly from an already-valid static JS string literal (e.g. `"<p>hi</p>"`).
    pub fn from_static_js_literal(js_lit: String) -> Self {
        let chunks = if let Some(s) = unquote_js_string(&js_lit) {
            vec![HtmlChunk::Static(s)]
        } else {
            vec![HtmlChunk::DynamicRaw(js_lit.clone())]
        };
        Self {
            js_expr: js_lit,
            is_static: true,
            needs_hesc: false,
            needs_hchild: false,
            inlined_components: HashSet::new(),
            chunks,
        }
    }
}

/// AOT-fusable `jsxRenderer(({ children }) => <Layout>{children}</Layout>, options?)` middleware.
#[derive(Debug, Clone)]
pub struct JsxRendererMw {
    pub doc_type: String,
    pub children_param: String,
    pub body_expr: String,
}

#[derive(Debug, Clone)]
enum HtmlChunk {
    Static(String),
    DynamicRaw(String),
    DynamicEscaped(String),
    DynamicChild(String),
}

impl JsxContext {
    pub fn from_app(app: &AppIR) -> Self {
        let mut ctx = Self::default();

        // 1. Collect JSX runtime & jsx-renderer import bindings
        for import_stmt in &app.passthrough_imports {
            let allocator = Allocator::default();
            let parsed = Parser::new(&allocator, import_stmt, SourceType::mjs()).parse();
            if !parsed.diagnostics.is_empty() {
                continue;
            }
            for stmt in &parsed.program.body {
                let Statement::ImportDeclaration(decl) = stmt else {
                    continue;
                };
                let Some(src) = decl.source.value.as_str() else {
                    continue;
                };
                let Some(specifiers) = &decl.specifiers else {
                    continue;
                };
                for spec in specifiers {
                    let ImportDeclarationSpecifier::ImportSpecifier(named) = spec else {
                        continue;
                    };
                    let imported = match &named.imported {
                        ModuleExportName::IdentifierName(id) => id.name.as_str(),
                        ModuleExportName::IdentifierReference(id) => id.name.as_str(),
                        ModuleExportName::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                    };
                    let local = named.local.name.as_str().to_string();
                    if src == "hono/jsx/jsx-runtime" || src == "hono/jsx/jsx-dev-runtime" {
                        if imported == "jsx" || imported == "jsxs" || imported == "jsxDEV" {
                            ctx.jsx_fns.insert(local);
                        } else if imported == "Fragment" {
                            ctx.fragment_ids.insert(local);
                        }
                    } else if src == "hono/jsx-renderer" && imported == "jsxRenderer" {
                        ctx.jsx_renderer_ids.insert(local);
                    }
                }
            }
        }

        if ctx.jsx_fns.is_empty() {
            return ctx;
        }

        // 2. Collect local synchronous function components from passthrough_stmts
        for (idx, stmt_src) in app.passthrough_stmts.iter().enumerate() {
            if let Some(comp) = extract_local_component(stmt_src, idx, &ctx.jsx_fns) {
                ctx.components.insert(comp.name.clone(), comp);
            }
        }

        ctx
    }

    pub fn has_jsx(&self) -> bool {
        !self.jsx_fns.is_empty()
    }
}

/// Check if a passthrough import statement is solely from `hono/jsx/jsx-runtime` (or dev runtime).
pub fn is_jsx_runtime_import(import_stmt: &str) -> bool {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, import_stmt, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return false;
    };
    matches!(
        decl.source.value.as_str(),
        Some("hono/jsx/jsx-runtime" | "hono/jsx/jsx-dev-runtime")
    )
}

/// Check if a passthrough import statement is solely `jsxRenderer` from `hono/jsx-renderer`.
pub fn is_jsx_renderer_only_import(import_stmt: &str) -> bool {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, import_stmt, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return false;
    };
    if decl.source.value.as_str() != Some("hono/jsx-renderer") {
        return false;
    }
    let Some(specs) = &decl.specifiers else {
        return false;
    };
    !specs.is_empty()
        && specs.iter().all(|s| {
            let ImportDeclarationSpecifier::ImportSpecifier(named) = s else {
                return false;
            };
            let imported = match &named.imported {
                ModuleExportName::IdentifierName(id) => id.name.as_str(),
                ModuleExportName::IdentifierReference(id) => id.name.as_str(),
                ModuleExportName::StringLiteral(st) => st.value.as_str().unwrap_or(""),
            };
            imported == "jsxRenderer"
        })
}

fn extract_local_component(
    stmt_src: &str,
    stmt_index: usize,
    jsx_fns: &HashSet<String>,
) -> Option<LocalComponent> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, stmt_src, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    match &parsed.program.body[0] {
        Statement::VariableDeclaration(vdecl) => {
            if vdecl.declarations.len() != 1 {
                return None;
            }
            let decl = &vdecl.declarations[0];
            let BindingPattern::BindingIdentifier(id) = &decl.id else {
                return None;
            };
            let name = id.name.as_str();
            // Convention: JSX components start with an uppercase ASCII letter
            if !name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                return None;
            }
            let init = decl.init.as_ref()?;
            let init = unwrap_parens(init);
            match init {
                Expression::ArrowFunctionExpression(arrow) => {
                    if arrow.r#async || arrow.params.rest.is_some() || arrow.params.items.len() > 1
                    {
                        return None;
                    }
                    let param = if arrow.params.items.is_empty() {
                        ComponentParam::None
                    } else {
                        extract_component_param(&arrow.params.items[0].pattern, stmt_src)?
                    };
                    let body_expr_node = match &arrow.body {
                        ArrowFunctionBody::FunctionBody(fb) => {
                            if fb.statements.len() != 1 {
                                return None;
                            }
                            let Statement::ReturnStatement(ret) = &fb.statements[0] else {
                                return None;
                            };
                            unwrap_parens(ret.argument.as_ref()?)
                        }
                        other => unwrap_parens(other.as_expression()?),
                    };
                    if !is_jsx_call(body_expr_node, jsx_fns) {
                        return None;
                    }
                    let span = body_expr_node.span();
                    Some(LocalComponent {
                        name: name.to_string(),
                        param,
                        body_expr: stmt_src[span.start as usize..span.end as usize].to_string(),
                        stmt_index,
                    })
                }
                Expression::FunctionExpression(func) => {
                    if func.r#async
                        || func.generator
                        || func.params.rest.is_some()
                        || func.params.items.len() > 1
                    {
                        return None;
                    }
                    let param = if func.params.items.is_empty() {
                        ComponentParam::None
                    } else {
                        extract_component_param(&func.params.items[0].pattern, stmt_src)?
                    };
                    let fb = func.body.as_deref()?;
                    if fb.statements.len() != 1 {
                        return None;
                    }
                    let Statement::ReturnStatement(ret) = &fb.statements[0] else {
                        return None;
                    };
                    let body_expr_node = unwrap_parens(ret.argument.as_ref()?);
                    if !is_jsx_call(body_expr_node, jsx_fns) {
                        return None;
                    }
                    let span = body_expr_node.span();
                    Some(LocalComponent {
                        name: name.to_string(),
                        param,
                        body_expr: stmt_src[span.start as usize..span.end as usize].to_string(),
                        stmt_index,
                    })
                }
                _ => None,
            }
        }
        Statement::FunctionDeclaration(func) => {
            if func.r#async
                || func.generator
                || func.params.rest.is_some()
                || func.params.items.len() > 1
            {
                return None;
            }
            let id = func.id.as_ref()?;
            let name = id.name.as_str();
            if !name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                return None;
            }
            let param = if func.params.items.is_empty() {
                ComponentParam::None
            } else {
                extract_component_param(&func.params.items[0].pattern, stmt_src)?
            };
            let fb = func.body.as_deref()?;
            if fb.statements.len() != 1 {
                return None;
            }
            let Statement::ReturnStatement(ret) = &fb.statements[0] else {
                return None;
            };
            let body_expr_node = unwrap_parens(ret.argument.as_ref()?);
            if !is_jsx_call(body_expr_node, jsx_fns) {
                return None;
            }
            let span = body_expr_node.span();
            Some(LocalComponent {
                name: name.to_string(),
                param,
                body_expr: stmt_src[span.start as usize..span.end as usize].to_string(),
                stmt_index,
            })
        }
        _ => None,
    }
}

fn extract_component_param(pat: &BindingPattern<'_>, src: &str) -> Option<ComponentParam> {
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            Some(ComponentParam::SingleIdent(id.name.as_str().to_string()))
        }
        BindingPattern::ObjectPattern(obj) => {
            if obj.rest.is_some() {
                return None;
            }
            let mut bindings = Vec::new();
            for prop in &obj.properties {
                let key = match &prop.key {
                    PropertyKey::StaticIdentifier(id) => id.name.as_str().to_string(),
                    PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                        s.value.as_str()?.to_string()
                    }
                    _ => return None,
                };
                match &prop.value {
                    BindingPattern::BindingIdentifier(id) => {
                        bindings.push((key, id.name.as_str().to_string(), None));
                    }
                    BindingPattern::AssignmentPattern(assign) => {
                        let BindingPattern::BindingIdentifier(id) = &assign.left else {
                            return None;
                        };
                        let rspan = assign.right.span();
                        let def_src = src[rspan.start as usize..rspan.end as usize].to_string();
                        bindings.push((key, id.name.as_str().to_string(), Some(def_src)));
                    }
                    _ => return None,
                }
            }
            Some(ComponentParam::Destructured(bindings))
        }
        _ => None,
    }
}

fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn is_jsx_call(expr: &Expression<'_>, jsx_fns: &HashSet<String>) -> bool {
    let Expression::CallExpression(call) = unwrap_parens(expr) else {
        return false;
    };
    let Expression::Identifier(callee) = &call.callee else {
        return false;
    };
    jsx_fns.contains(callee.name.as_str())
}

/// Try to extract an AOT-fusable `jsxRenderer(({ children }) => <Layout>{children}</Layout>, options?)`.
pub fn extract_jsx_renderer_middleware(js_code: &str, ctx: &JsxContext) -> Option<JsxRendererMw> {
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

    // Parse optional 2nd argument: `{ docType?: boolean | string, stream?: false }`
    let mut doc_type = "<!DOCTYPE html>".to_string();
    if call.arguments.len() == 2 {
        let Some(Expression::ObjectExpression(obj)) = call.arguments[1].as_expression() else {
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

    // Parse 1st argument: `({ children }) => <Layout>{children}</Layout>`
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
    // Only fuse layouts that destructure solely `{ children }` (no custom props / Layout)
    if bindings.len() != 1 || bindings[0].0 != "children" || bindings[0].2.is_some() {
        return None;
    }
    let children_param = bindings[0].1.clone();
    let body_expr_node = match &arrow.body {
        ArrowFunctionBody::FunctionBody(fb) => {
            if fb.statements.len() != 1 {
                return None;
            }
            let Statement::ReturnStatement(ret) = &fb.statements[0] else {
                return None;
            };
            unwrap_parens(ret.argument.as_ref()?)
        }
        other => unwrap_parens(other.as_expression()?),
    };
    if !is_jsx_call(body_expr_node, &ctx.jsx_fns) {
        return None;
    }
    let span = body_expr_node.span();
    let body_expr = wrapped[span.start as usize..span.end as usize].to_string();

    // Verify the layout itself compiles cleanly with a dummy children placeholder
    let probe = JsxRendererMw {
        doc_type,
        children_param,
        body_expr,
    };
    let dummy_body = CompiledHtml::from_static_js_literal("\"\"".to_string());
    probe.fuse_with_body(&dummy_body, ctx, &HashSet::new())?;
    Some(probe)
}

impl JsxRendererMw {
    /// Fuse this `jsxRenderer` layout with an already-compiled HTML body expression.
    pub fn fuse_with_body(
        &self,
        body: &CompiledHtml,
        ctx: &JsxContext,
        safe_raw_vars: &HashSet<&str>,
    ) -> Option<CompiledHtml> {
        let mut chunks: Vec<HtmlChunk> = Vec::new();
        if !self.doc_type.is_empty() {
            chunks.push(HtmlChunk::Static(self.doc_type.clone()));
        }

        let mut env: HashMap<String, BoundProp> = HashMap::new();
        env.insert(
            self.children_param.clone(),
            BoundProp::CompiledRawHtml(body.clone()),
        );

        let mut visiting = HashSet::new();
        let mut inlined_components = body.inlined_components.clone();
        compile_jsx_str_into_chunks(
            &self.body_expr,
            ctx,
            safe_raw_vars,
            &env,
            0,
            &mut visiting,
            &mut inlined_components,
            &mut chunks,
        )?;

        let mut compiled = finalize_chunks(chunks, inlined_components);
        compiled.needs_hesc |= body.needs_hesc;
        compiled.needs_hchild |= body.needs_hchild;
        Some(compiled)
    }
}

#[derive(Debug, Clone)]
enum BoundProp {
    /// A raw JS expression from caller props (e.g. `c.req.param("name")` rewritten to `__pyris_decode(__s1)`).
    Expr(String),
    /// An already-compiled HTML fragment (e.g. `children` passed into a layout or component).
    CompiledRawHtml(CompiledHtml),
}

/// Compile a JS expression that may be a `_jsx(...)` / `_jsxs(...)` call into a guaranteed-string
/// HTML expression. Returns `None` if the expression is not a JSX call or uses unsupported dynamic features.
pub fn compile_jsx_expr(
    expr_src: &str,
    ctx: &JsxContext,
    safe_raw_vars: &HashSet<&str>,
) -> Option<CompiledHtml> {
    if !ctx.has_jsx() {
        return None;
    }
    let mut chunks = Vec::new();
    let env = HashMap::new();
    let mut visiting = HashSet::new();
    let mut inlined_components = HashSet::new();
    compile_jsx_str_into_chunks(
        expr_src,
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

#[allow(clippy::too_many_arguments)]
fn compile_jsx_str_into_chunks(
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

            // Extract caller prop values into a map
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
                    // Pre-compile children as HTML if it's a JSX tree or static text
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

            // Build child component environment
            let mut comp_env: HashMap<String, BoundProp> = HashMap::new();
            match &comp.param {
                ComponentParam::None => {}
                ComponentParam::SingleIdent(props_ident) => {
                    // Map `props.<k>` by storing `props.<k>` keys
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

        // Unknown / async / imported component -> fallback
        return None;
    }

    // Case 3: Intrinsic HTML tag (`_jsx("div", { ... })`)
    let Expression::StringLiteral(tag_lit) = tag_expr else {
        return None;
    };
    let tag = tag_lit.value.as_str()?;
    // Guard against weird tag names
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
            // Spread properties (`...props`) -> fallback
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
            // Event handler prop -> fallback
            return None;
        }

        let attr_name = if raw_key == "className" {
            "class".to_string()
        } else {
            raw_key
        };

        compile_attr(
            &attr_name,
            &p.value,
            src,
            safe_raw_vars,
            env,
            chunks,
        )?;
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

fn compile_attr(
    attr_name: &str,
    val_expr: &Expression<'_>,
    src: &str,
    safe_raw_vars: &HashSet<&str>,
    env: &HashMap<String, BoundProp>,
    chunks: &mut Vec<HtmlChunk>,
) -> Option<()> {
    let val_expr = unwrap_parens(val_expr);

    // If `val_expr` is a bound prop identifier/member, re-parse if it's a literal or treat as dynamic
    if let Some(bound) = lookup_bound_prop(val_expr, env) {
        return match bound {
            BoundProp::CompiledRawHtml(_) => None,
            BoundProp::Expr(e_src) => {
                compile_attr_expr_str(attr_name, &e_src, safe_raw_vars, chunks)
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
            chunks.push(HtmlChunk::Static(format!(" {attr_name}=\"{}\"", n.raw.as_ref().map(|r| r.as_str()).unwrap_or(""))));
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
        Expression::ObjectExpression(_) if attr_name == "style" => {
            // Style object requires camelCase->kebab-case conversion -> fallback
            None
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
        _ => {}
    }

    if attr_name == "style" || is_boolean_attr(attr_name) {
        return None;
    }

    // Only AOT-compile dynamic attribute expressions that are guaranteed non-nullish strings or numbers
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
        // Could be null/undefined/boolean/object -> fallback to runtime JSX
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

    // Check if this child is a bound prop (e.g. `name` or `children` inside a component/layout)
    if let Some(bound) = lookup_bound_prop(expr, env) {
        return match bound {
            BoundProp::CompiledRawHtml(compiled) => {
                chunks.extend(compiled.chunks.clone());
                Some(())
            }
            BoundProp::Expr(e_src) => {
                compile_dynamic_child_str(&e_src, safe_raw_vars, chunks);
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
        _ => {
            let resolved = resolve_expr_with_env(expr, src, env)?;
            compile_dynamic_child_str(&resolved, safe_raw_vars, chunks);
            Some(())
        }
    }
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

fn lookup_bound_prop<'a>(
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

/// Resolve an expression to JS source, substituting any bound props from `env`.
fn resolve_expr_with_env(
    expr: &Expression<'_>,
    src: &str,
    env: &HashMap<String, BoundProp>,
) -> Option<String> {
    if let Some(bound) = lookup_bound_prop(expr, env) {
        return match bound {
            BoundProp::Expr(s) => Some(s.clone()),
            BoundProp::CompiledRawHtml(_) => None,
        };
    }
    let span = expr.span();
    let raw = &src[span.start as usize..span.end as usize];
    if env.is_empty() {
        return Some(raw.to_string());
    }
    // If the expression references any bound identifier inside a compound expression,
    // conservatively bail out unless it doesn't contain any bound name.
    for key in env.keys() {
        let base = key.split('.').next().unwrap_or(key);
        if raw.contains(base) {
            return None;
        }
    }
    Some(raw.to_string())
}

fn is_safe_raw_expr(
    expr_src: &str,
    expr: &Expression<'_>,
    safe_raw_vars: &HashSet<&str>,
) -> bool {
    if safe_raw_vars.contains(expr_src.trim()) {
        return true;
    }
    matches!(expr, Expression::NumericLiteral(_))
}

fn is_guaranteed_string_expr(expr_src: &str, expr: &Expression<'_>) -> bool {
    let t = expr_src.trim();
    if t.starts_with("__pyris_decode(") {
        return true;
    }
    match expr {
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => true,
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
        _ => false,
    }
}

fn prop_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
            s.value.as_str().map(|v| v.to_string())
        }
        _ => None,
    }
}

fn unquote_js_string(js_lit: &str) -> Option<String> {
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

/// Merge adjacent static chunks and emit the final minimal JS string expression.
fn finalize_chunks(
    chunks: Vec<HtmlChunk>,
    inlined_components: HashSet<String>,
) -> CompiledHtml {
    let mut merged: Vec<HtmlChunk> = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        match chunk {
            HtmlChunk::Static(s) => {
                if s.is_empty() {
                    continue;
                }
                if let Some(HtmlChunk::Static(prev)) = merged.last_mut() {
                    prev.push_str(&s);
                } else {
                    merged.push(HtmlChunk::Static(s));
                }
            }
            other => merged.push(other),
        }
    }

    if merged.is_empty() {
        return CompiledHtml {
            js_expr: "\"\"".to_string(),
            is_static: true,
            needs_hesc: false,
            needs_hchild: false,
            inlined_components,
            chunks: Vec::new(),
        };
    }

    if merged.len() == 1 {
        if let HtmlChunk::Static(s) = &merged[0] {
            return CompiledHtml {
                js_expr: format!("{s:?}"),
                is_static: true,
                needs_hesc: false,
                needs_hchild: false,
                inlined_components,
                chunks: merged,
            };
        }
    }

    let mut needs_hesc = false;
    let mut needs_hchild = false;
    let mut parts: Vec<String> = Vec::with_capacity(merged.len());
    let mut has_string_prefix = false;

    for chunk in &merged {
        match chunk {
            HtmlChunk::Static(s) => {
                has_string_prefix = true;
                parts.push(format!("{s:?}"));
            }
            HtmlChunk::DynamicRaw(e) => {
                if !has_string_prefix {
                    parts.push("\"\"".to_string());
                    has_string_prefix = true;
                }
                parts.push(format!("({e})"));
            }
            HtmlChunk::DynamicEscaped(e) => {
                needs_hesc = true;
                has_string_prefix = true;
                parts.push(format!("__pyris_hesc({e})"));
            }
            HtmlChunk::DynamicChild(e) => {
                needs_hesc = true;
                needs_hchild = true;
                has_string_prefix = true;
                parts.push(format!("__pyris_hchild({e})"));
            }
        }
    }

    let js_expr = parts.join(" + ");
    let needs_hchild = needs_hchild || js_expr.contains("__pyris_hchild(");
    let needs_hesc = needs_hesc || needs_hchild || js_expr.contains("__pyris_hesc(");
    CompiledHtml {
        js_expr,
        is_static: false,
        needs_hesc,
        needs_hchild,
        inlined_components,
        chunks: merged,
    }
}

/// Check if an identifier appears in a JS source string as a whole word.
pub fn contains_ident(code: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = code.as_bytes();
    let needle = ident.as_bytes();
    let mut start = 0;
    while let Some(pos) = code[start..].find(ident) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let after = abs + needle.len();
        let after_ok = after >= bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}
