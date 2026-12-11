//! Ahead-of-time JSX-to-HTML compiler for `hono/jsx` and `hono/jsx-renderer`.
//!
//! Compiles `_jsx(...)` / `_jsxs(...)` trees (including local synchronous function
//! components, conditional JSX, `.map()` list rendering, static `style` objects,
//! `jsxRenderer` layouts with custom props, and `c.setRenderer` wrappers) directly
//! into static HTML string literals or zero-allocation string concatenation expressions,
//! preserving 100% Hono v5 escaping, void-element, boolean-attribute, and CSS parity.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrayExpressionElement, ArrowFunctionBody, BinaryOperator, BindingPattern, CallExpression,
    Expression, ImportDeclarationSpecifier, LogicalOperator, ModuleExportName, ObjectPropertyKind,
    PropertyKey, Statement, UnaryOperator,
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

/// Matches Hono v5's unitless CSS property pattern from `styleObjectForEach`:
/// `/^(?:a|border-im|column(?:-c|s)|flex(?:$|-[^b])|grid-(?!.*gap)(?:ar|[^a])|font-w|li|or|sca|st|ta|wido|z)|ty$/`
fn is_unitless_css_prop(key: &str) -> bool {
    if key.ends_with("ty") {
        return true;
    }
    if key.starts_with('a')
        || key.starts_with("border-im")
        || key.starts_with("column-c")
        || key.starts_with("columns")
        || key.starts_with("font-w")
        || key.starts_with("li")
        || key.starts_with("or")
        || key.starts_with("sca")
        || key.starts_with("st")
        || key.starts_with("ta")
        || key.starts_with("wido")
        || key.starts_with('z')
    {
        return true;
    }
    if key == "flex" {
        return true;
    }
    if let Some(rest) = key.strip_prefix("flex-") {
        if !rest.is_empty() && !rest.starts_with('b') {
            return true;
        }
    }
    if let Some(rest) = key.strip_prefix("grid-") {
        if !rest.contains("gap")
            && (rest.starts_with("ar") || (!rest.is_empty() && !rest.starts_with('a')))
        {
            return true;
        }
    }
    false
}

fn camel_to_kebab_css(k: &str) -> String {
    if k.starts_with('-') || !k.bytes().any(|b| b.is_ascii_uppercase()) {
        return k.to_string();
    }
    let mut out = String::with_capacity(k.len() + 4);
    for ch in k.chars() {
        if ch.is_ascii_uppercase() {
            out.push('-');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_valid_css_prop_name(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_safe_static_css_value(val: &str) -> bool {
    !val.contains(';')
        && !val.contains('{')
        && !val.contains('}')
        && !val.contains("/*")
        && !val.contains('"')
        && !val.contains('\'')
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

/// A leading statement inside a multi-statement JSX component before `return <JSX>;`.
#[derive(Debug, Clone)]
pub enum ComponentStmt {
    Const { name: String, init_expr: String },
    AwaitExpr(String),
}

/// A local or imported function component eligible for AOT inlining.
#[derive(Debug, Clone)]
pub struct LocalComponent {
    pub name: String,
    pub param: ComponentParam,
    /// Optional leading `const <ident> = <expr>;` or `await <expr>;` statements before `return <JSX>;`.
    pub leading_stmts: Vec<ComponentStmt>,
    /// True if the component is declared `async`.
    pub is_async: bool,
    /// Raw JS expression of the returned JSX tree.
    pub body_expr: String,
    /// Index into `app.passthrough_stmts` where this component was declared.
    pub stmt_index: usize,
}

/// Extracted JSX & `hono/html` runtime bindings + local/imported components for an `AppIR`.
#[derive(Debug, Default, Clone)]
pub struct JsxContext {
    pub jsx_fns: HashSet<String>,
    pub fragment_ids: HashSet<String>,
    pub jsx_renderer_ids: HashSet<String>,
    pub html_tag_ids: HashSet<String>,
    pub raw_fn_ids: HashSet<String>,
    pub components: HashMap<String, LocalComponent>,
    /// Local binding names of cross-file JSX components imported from relative modules.
    pub imported_component_locals: HashSet<String>,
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
    /// Whether `__pyris_hesc_dec` helper is referenced.
    pub needs_hesc_dec: bool,
    /// Whether `__pyris_hchild` helper is referenced.
    pub needs_hchild: bool,
    /// Whether `__pyris_hmap` helper is referenced.
    pub needs_hmap: bool,
    /// Whether the compiled expression still invokes non-builtin user functions that may throw.
    pub has_user_call: bool,
    /// Whether the compiled expression contains `await` (from an inlined `async` JSX component).
    pub is_async: bool,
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
            needs_hesc_dec: false,
            needs_hchild: false,
            needs_hmap: false,
            has_user_call: false,
            is_async: false,
            inlined_components: HashSet::new(),
            chunks,
        }
    }
}

/// Kind of AOT-fusable renderer middleware.
#[derive(Debug, Clone)]
pub enum RendererKind {
    /// Official `jsxRenderer(({ children, ...props }) => <Layout>...</Layout>, options?)`
    JsxLayout {
        doc_type: String,
        bindings: Vec<(String, String, Option<String>)>,
        body_expr: String,
    },
    /// Custom `async (c, next) => { c.setRenderer((content) => c.html(`...${content}...`)); await next(); }`
    CustomTemplate {
        prefix: String,
        suffix: String,
    },
}

/// AOT-fusable renderer middleware (`jsxRenderer` or `c.setRenderer`).
#[derive(Debug, Clone)]
pub struct JsxRendererMw {
    pub kind: RendererKind,
}

#[derive(Debug, Clone)]
enum HtmlChunk {
    Static(String),
    DynamicRaw(String),
    /// Dynamic HTML expression containing `await` (from an inlined `async` JSX component).
    AsyncRaw(String),
    DynamicEscaped(String),
    DynamicChild(String),
    Conditional {
        cond: String,
        cons: Vec<HtmlChunk>,
        alt: Vec<HtmlChunk>,
    },
}

impl JsxContext {
    pub fn from_app(app: &AppIR) -> Self {
        let mut ctx = Self::default();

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
                    } else if src == "hono/html" {
                        if imported == "html" {
                            ctx.html_tag_ids.insert(local);
                        } else if imported == "raw" {
                            ctx.raw_fn_ids.insert(local);
                        }
                    }
                }
            }
        }

        if !ctx.jsx_fns.is_empty() {
            for (idx, stmt_src) in app.passthrough_stmts.iter().enumerate() {
                if let Some(comp) = extract_local_component(stmt_src, idx, &ctx.jsx_fns) {
                    ctx.components.insert(comp.name.clone(), comp);
                }
            }
        }

        // Round 12: Register verified self-contained cross-file JSX components
        for ext_mod in &app.imported_jsx_modules {
            register_imported_jsx_module(ext_mod, &mut ctx);
        }

        ctx
    }

    pub fn has_jsx(&self) -> bool {
        !self.jsx_fns.is_empty() || !self.html_tag_ids.is_empty()
    }
}

/// Check if a relative component import can be completely tree-shaken because every imported
/// binding was registered as an AOT-inlinable JSX component and is unused in `active_code`.
pub fn is_prunable_imported_jsx_import(
    import_stmt: &str,
    imported_locals: &HashSet<String>,
    active_code: &str,
) -> bool {
    if imported_locals.is_empty() {
        return false;
    }
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, import_stmt, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return false;
    };
    let Some(src) = decl.source.value.as_str() else {
        return false;
    };
    if !src.starts_with("./") && !src.starts_with("../") {
        return false;
    }
    let Some(specs) = &decl.specifiers else {
        return false;
    };
    !specs.is_empty()
        && specs.iter().all(|s| {
            let local = match s {
                ImportDeclarationSpecifier::ImportSpecifier(named) => named.local.name.as_str(),
                ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => def.local.name.as_str(),
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => return false,
            };
            imported_locals.contains(local) && !contains_ident(active_code, local)
        })
}

fn register_imported_jsx_module(ext_mod: &crate::ir::ImportedJsxModule, ctx: &mut JsxContext) {
    use oxc_ast::ast::{Declaration, ExportDefaultDeclarationKind};

    let src = &ext_mod.js_source;
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, src, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return;
    }

    let mut mod_jsx_fns = HashSet::new();
    let mut mod_frag_ids = HashSet::new();
    // Round 14: Seed `external_verified` with already-registered transitive child components
    // imported by this module (registered earlier via post-order DFS in `project.rs`).
    let mut external_verified: HashSet<String> = HashSet::new();
    let mut has_barrel_reexports = false;

    for stmt in &parsed.program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                let Some(imp_src) = decl.source.value.as_str() else {
                    continue;
                };
                let Some(specs) = &decl.specifiers else {
                    continue;
                };
                if imp_src == "hono/jsx/jsx-runtime" || imp_src == "hono/jsx/jsx-dev-runtime" {
                    for spec in specs {
                        let ImportDeclarationSpecifier::ImportSpecifier(named) = spec else {
                            continue;
                        };
                        let imported = match &named.imported {
                            ModuleExportName::IdentifierName(id) => id.name.as_str(),
                            ModuleExportName::IdentifierReference(id) => id.name.as_str(),
                            ModuleExportName::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                        };
                        let local = named.local.name.as_str().to_string();
                        if imported == "jsx" || imported == "jsxs" || imported == "jsxDEV" {
                            mod_jsx_fns.insert(local);
                        } else if imported == "Fragment" {
                            mod_frag_ids.insert(local);
                        }
                    }
                } else if imp_src.starts_with("./") || imp_src.starts_with("../") {
                    for spec in specs {
                        let local = match spec {
                            ImportDeclarationSpecifier::ImportSpecifier(named) => {
                                named.local.name.as_str()
                            }
                            ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                                def.local.name.as_str()
                            }
                            ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => continue,
                        };
                        if ctx.components.contains_key(local) {
                            external_verified.insert(local.to_string());
                        }
                    }
                }
            }
            Statement::ExportFromDeclaration(_) => {
                has_barrel_reexports = true;
            }
            _ => {}
        }
    }
    if mod_jsx_fns.is_empty() && !has_barrel_reexports {
        return;
    }

    // Extract all local, exported, and barrel re-exported pure JSX components in this module
    let mut mod_components: HashMap<String, LocalComponent> = HashMap::new();
    let mut exports_map: HashMap<String, String> = HashMap::new(); // exported_name -> internal_name

    for stmt in &parsed.program.body {
        match stmt {
            Statement::VariableDeclaration(_) | Statement::FunctionDeclaration(_) => {
                let sp = stmt.span();
                let s_src = &src[sp.start as usize..sp.end as usize];
                if let Some(comp) = extract_local_component(s_src, usize::MAX, &mod_jsx_fns) {
                    mod_components.insert(comp.name.clone(), comp);
                }
            }
            Statement::ExportDeclaration(ed) => {
                let sp = match &ed.declaration {
                    Declaration::VariableDeclaration(v) => v.span(),
                    Declaration::FunctionDeclaration(f) => f.span(),
                    _ => continue,
                };
                let d_src = &src[sp.start as usize..sp.end as usize];
                if let Some(comp) = extract_local_component(d_src, usize::MAX, &mod_jsx_fns) {
                    exports_map.insert(comp.name.clone(), comp.name.clone());
                    mod_components.insert(comp.name.clone(), comp);
                }
            }
            Statement::ExportFromDeclaration(ef) => {
                // Round 14: Barrel re-export `export { Foo, Bar as Baz } from "./..."`.
                // Post-order DFS already registered the child component under `exported`.
                for spec in &ef.specifiers {
                    let exported = match &spec.exported {
                        ModuleExportName::IdentifierName(id) => id.name.as_str(),
                        ModuleExportName::IdentifierReference(id) => id.name.as_str(),
                        ModuleExportName::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                    };
                    if let Some(comp) = ctx.components.get(exported) {
                        mod_components.insert(exported.to_string(), comp.clone());
                        exports_map.insert(exported.to_string(), exported.to_string());
                        external_verified.insert(exported.to_string());
                    }
                }
            }
            Statement::ExportNamedDeclaration(en) => {
                for spec in &en.specifiers {
                    let local = match &spec.local {
                        ModuleExportName::IdentifierName(id) => id.name.as_str(),
                        ModuleExportName::IdentifierReference(id) => id.name.as_str(),
                        ModuleExportName::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                    };
                    let exported = match &spec.exported {
                        ModuleExportName::IdentifierName(id) => id.name.as_str(),
                        ModuleExportName::IdentifierReference(id) => id.name.as_str(),
                        ModuleExportName::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                    };
                    exports_map.insert(exported.to_string(), local.to_string());
                }
            }
            Statement::ExportDefaultDeclaration(ed) => match &ed.declaration {
                ExportDefaultDeclarationKind::Identifier(id) => {
                    exports_map.insert("default".to_string(), id.name.as_str().to_string());
                }
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    let sp = f.span();
                    let d_src = &src[sp.start as usize..sp.end as usize];
                    let synthetic = if f.id.is_some() {
                        d_src.to_string()
                    } else {
                        d_src.replacen("function", "function PyrisDefaultComp", 1)
                    };
                    if let Some(comp) =
                        extract_local_component(&synthetic, usize::MAX, &mod_jsx_fns)
                    {
                        exports_map.insert("default".to_string(), comp.name.clone());
                        mod_components.insert(comp.name.clone(), comp);
                    }
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        let sp = expr.span();
                        let e_src = &src[sp.start as usize..sp.end as usize];
                        let synthetic = format!("const PyrisDefaultComp = {e_src};");
                        if let Some(comp) =
                            extract_local_component(&synthetic, usize::MAX, &mod_jsx_fns)
                        {
                            exports_map.insert("default".to_string(), comp.name.clone());
                            mod_components.insert(comp.name.clone(), comp);
                        }
                    }
                }
            },
            _ => {}
        }
    }

    if mod_components.is_empty() {
        return;
    }

    // Fixpoint check: keep only self-contained components whose free identifiers are
    // bound props, JSX runtime fns, safe JS globals, already-verified transitive imports,
    // or other verified components in this module.
    let mut verified: HashSet<String> = external_verified;
    for _ in 0..5 {
        let prev_len = verified.len();
        for (name, comp) in &mod_components {
            if verified.contains(name) {
                continue;
            }
            if is_component_self_contained(comp, &mod_jsx_fns, &mod_frag_ids, &verified) {
                verified.insert(name.clone());
            }
        }
        if verified.len() == prev_len {
            break;
        }
    }

    if verified.is_empty() {
        return;
    }

    // Merge module's JSX runtime fns/fragments so inlined bodies compile cleanly
    ctx.jsx_fns.extend(mod_jsx_fns);
    ctx.fragment_ids.extend(mod_frag_ids);

    let mut registered_any = false;
    for (imported_name, local_name) in &ext_mod.bindings {
        let Some(internal_name) = exports_map.get(imported_name) else {
            continue;
        };
        if !verified.contains(internal_name) {
            continue;
        }
        if let Some(comp) = mod_components.get(internal_name) {
            if !ctx.components.contains_key(local_name) {
                let mut cloned = comp.clone();
                cloned.name = local_name.clone();
                cloned.stmt_index = usize::MAX;
                ctx.components.insert(local_name.clone(), cloned);
            }
            if ext_mod.is_direct_import {
                ctx.imported_component_locals.insert(local_name.clone());
            }
            registered_any = true;
        }
    }

    // Also register verified internal helper components from this module (e.g. `Badge` called by `Card`)
    if registered_any {
        for name in &verified {
            if !ctx.components.contains_key(name) {
                if let Some(comp) = mod_components.get(name) {
                    ctx.components.insert(name.clone(), comp.clone());
                }
            }
        }
    }
}

fn is_component_self_contained(
    comp: &LocalComponent,
    jsx_fns: &HashSet<String>,
    frag_ids: &HashSet<String>,
    verified_comps: &HashSet<String>,
) -> bool {
    let mut allowed: HashSet<&str> = HashSet::new();
    for f in jsx_fns {
        allowed.insert(f.as_str());
    }
    for f in frag_ids {
        allowed.insert(f.as_str());
    }
    for c in verified_comps {
        allowed.insert(c.as_str());
    }
    for g in [
        "undefined",
        "String",
        "Number",
        "Boolean",
        "Math",
        "JSON",
        "Array",
        "Promise",
    ] {
        allowed.insert(g);
    }
    match &comp.param {
        ComponentParam::None => {}
        ComponentParam::SingleIdent(id) => {
            allowed.insert(id.as_str());
        }
        ComponentParam::Destructured(bindings) => {
            for (_, local, _) in bindings {
                allowed.insert(local.as_str());
            }
        }
    }

    let check_expr_str = |expr_src: &str, allowed_set: &HashSet<&str>, allow_await: bool| -> bool {
        let wrapped = if allow_await {
            format!("async () => ({expr_src});")
        } else {
            format!("({expr_src});")
        };
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
        if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
            return false;
        }
        let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
            return false;
        };
        let target_expr = if allow_await {
            let Expression::ArrowFunctionExpression(arrow) = &stmt.expression else {
                return false;
            };
            let Some(e) = arrow.body.as_expression() else {
                return false;
            };
            e
        } else {
            &stmt.expression
        };
        expr_refs_only_allowed(target_expr, allowed_set, allow_await)
    };

    for stmt in &comp.leading_stmts {
        match stmt {
            ComponentStmt::Const { name, init_expr } => {
                if !check_expr_str(init_expr, &allowed, comp.is_async) {
                    return false;
                }
                allowed.insert(name.as_str());
            }
            ComponentStmt::AwaitExpr(expr_src) => {
                if !comp.is_async || !check_expr_str(expr_src, &allowed, true) {
                    return false;
                }
            }
        }
    }

    check_expr_str(&comp.body_expr, &allowed, comp.is_async)
}

fn expr_refs_only_allowed(
    expr: &Expression<'_>,
    allowed: &HashSet<&str>,
    allow_await: bool,
) -> bool {
    match expr {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_) => true,
        Expression::Identifier(id) => allowed.contains(id.name.as_str()),
        Expression::ParenthesizedExpression(p) => {
            expr_refs_only_allowed(&p.expression, allowed, allow_await)
        }
        Expression::UnaryExpression(u) => expr_refs_only_allowed(&u.argument, allowed, allow_await),
        Expression::AwaitExpression(a) if allow_await => {
            expr_refs_only_allowed(&a.argument, allowed, allow_await)
        }
        Expression::BinaryExpression(b) => {
            expr_refs_only_allowed(&b.left, allowed, allow_await)
                && expr_refs_only_allowed(&b.right, allowed, allow_await)
        }
        Expression::LogicalExpression(l) => {
            expr_refs_only_allowed(&l.left, allowed, allow_await)
                && expr_refs_only_allowed(&l.right, allowed, allow_await)
        }
        Expression::ConditionalExpression(c) => {
            expr_refs_only_allowed(&c.test, allowed, allow_await)
                && expr_refs_only_allowed(&c.consequent, allowed, allow_await)
                && expr_refs_only_allowed(&c.alternate, allowed, allow_await)
        }
        Expression::TemplateLiteral(t) => t
            .expressions
            .iter()
            .all(|e| expr_refs_only_allowed(e, allowed, allow_await)),
        Expression::StaticMemberExpression(m) => {
            expr_refs_only_allowed(&m.object, allowed, allow_await)
        }
        Expression::ComputedMemberExpression(m) => {
            expr_refs_only_allowed(&m.object, allowed, allow_await)
                && expr_refs_only_allowed(&m.expression, allowed, allow_await)
        }
        Expression::CallExpression(c) => {
            expr_refs_only_allowed(&c.callee, allowed, allow_await)
                && c.arguments.iter().all(|a| {
                    a.as_expression()
                        .is_some_and(|e| expr_refs_only_allowed(e, allowed, allow_await))
                })
        }
        Expression::NewExpression(n) => {
            expr_refs_only_allowed(&n.callee, allowed, allow_await)
                && n.arguments.iter().all(|a| {
                    a.as_expression()
                        .is_some_and(|e| expr_refs_only_allowed(e, allowed, allow_await))
                })
        }
        Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
            ArrayExpressionElement::Elision(_) => true,
            ArrayExpressionElement::SpreadElement(s) => {
                expr_refs_only_allowed(&s.argument, allowed, allow_await)
            }
            _ => el
                .as_expression()
                .is_some_and(|e| expr_refs_only_allowed(e, allowed, allow_await)),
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
                        .is_some_and(|e| expr_refs_only_allowed(e, allowed, allow_await)),
                };
                key_ok && expr_refs_only_allowed(&op.value, allowed, allow_await)
            }
            ObjectPropertyKind::SpreadProperty(sp) => {
                expr_refs_only_allowed(&sp.argument, allowed, allow_await)
            }
            ObjectPropertyKind::MethodProperty(_) => false,
        }),
        Expression::ArrowFunctionExpression(arrow)
            if !arrow.r#async && arrow.params.rest.is_none() =>
        {
            let mut inner = allowed.clone();
            for item in &arrow.params.items {
                let BindingPattern::BindingIdentifier(id) = &item.pattern else {
                    return false;
                };
                inner.insert(id.name.as_str());
            }
            extract_single_return_arrow(&arrow.body)
                .is_some_and(|b| expr_refs_only_allowed(b, &inner, false))
        }
        _ => false,
    }
}

/// Check if a passthrough import statement is solely `html` / `raw` from `hono/html`.
pub fn is_hono_html_only_import(import_stmt: &str) -> bool {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, import_stmt, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return false;
    };
    if decl.source.value.as_str() != Some("hono/html") {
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
            imported == "html" || imported == "raw"
        })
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

fn extract_component_body(
    fb: &oxc_ast::ast::FunctionBody<'_>,
    stmt_src: &str,
    jsx_fns: &HashSet<String>,
    is_async: bool,
) -> Option<(Vec<ComponentStmt>, String)> {
    use oxc_ast::ast::VariableDeclarationKind;

    if fb.statements.is_empty() {
        return None;
    }
    let mut leading_stmts = Vec::new();
    for stmt in &fb.statements[..fb.statements.len() - 1] {
        match stmt {
            Statement::VariableDeclaration(vd) if vd.kind == VariableDeclarationKind::Const => {
                for decl in &vd.declarations {
                    let BindingPattern::BindingIdentifier(id) = &decl.id else {
                        return None;
                    };
                    let init = decl.init.as_ref()?;
                    let sp = init.span();
                    leading_stmts.push(ComponentStmt::Const {
                        name: id.name.as_str().to_string(),
                        init_expr: stmt_src[sp.start as usize..sp.end as usize].to_string(),
                    });
                }
            }
            Statement::ExpressionStatement(es)
                if is_async && matches!(es.expression, Expression::AwaitExpression(_)) =>
            {
                let sp = es.expression.span();
                leading_stmts.push(ComponentStmt::AwaitExpr(
                    stmt_src[sp.start as usize..sp.end as usize].to_string(),
                ));
            }
            _ => return None,
        }
    }
    let Statement::ReturnStatement(ret) = fb.statements.last()? else {
        return None;
    };
    let body_expr_node = unwrap_parens(ret.argument.as_ref()?);
    if !is_jsx_call(body_expr_node, jsx_fns) {
        return None;
    }
    let span = body_expr_node.span();
    Some((
        leading_stmts,
        stmt_src[span.start as usize..span.end as usize].to_string(),
    ))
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
            if !name.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                return None;
            }
            let init = unwrap_parens(decl.init.as_ref()?);
            match init {
                Expression::ArrowFunctionExpression(arrow) => {
                    if arrow.params.rest.is_some() || arrow.params.items.len() > 1 {
                        return None;
                    }
                    let param = if arrow.params.items.is_empty() {
                        ComponentParam::None
                    } else {
                        extract_component_param(&arrow.params.items[0].pattern, stmt_src)?
                    };
                    let (leading_stmts, body_expr) = match &arrow.body {
                        ArrowFunctionBody::FunctionBody(fb) => {
                            extract_component_body(fb, stmt_src, jsx_fns, arrow.r#async)?
                        }
                        other => {
                            let body_expr_node = unwrap_parens(other.as_expression()?);
                            if !is_jsx_call(body_expr_node, jsx_fns) {
                                return None;
                            }
                            let span = body_expr_node.span();
                            (
                                Vec::new(),
                                stmt_src[span.start as usize..span.end as usize].to_string(),
                            )
                        }
                    };
                    Some(LocalComponent {
                        name: name.to_string(),
                        param,
                        leading_stmts,
                        is_async: arrow.r#async,
                        body_expr,
                        stmt_index,
                    })
                }
                Expression::FunctionExpression(func) => {
                    if func.generator || func.params.rest.is_some() || func.params.items.len() > 1 {
                        return None;
                    }
                    let param = if func.params.items.is_empty() {
                        ComponentParam::None
                    } else {
                        extract_component_param(&func.params.items[0].pattern, stmt_src)?
                    };
                    let fb = func.body.as_deref()?;
                    let (leading_stmts, body_expr) =
                        extract_component_body(fb, stmt_src, jsx_fns, func.r#async)?;
                    Some(LocalComponent {
                        name: name.to_string(),
                        param,
                        leading_stmts,
                        is_async: func.r#async,
                        body_expr,
                        stmt_index,
                    })
                }
                _ => None,
            }
        }
        Statement::FunctionDeclaration(func) => {
            if func.generator || func.params.rest.is_some() || func.params.items.len() > 1 {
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
            let (leading_stmts, body_expr) =
                extract_component_body(fb, stmt_src, jsx_fns, func.r#async)?;
            Some(LocalComponent {
                name: name.to_string(),
                param,
                leading_stmts,
                is_async: func.r#async,
                body_expr,
                stmt_index,
            })
        }
        _ => None,
    }
}

fn extract_single_return_arrow<'a>(body: &'a ArrowFunctionBody<'a>) -> Option<&'a Expression<'a>> {
    match body {
        ArrowFunctionBody::FunctionBody(fb) => {
            if fb.statements.len() != 1 {
                return None;
            }
            let Statement::ReturnStatement(ret) = &fb.statements[0] else {
                return None;
            };
            Some(unwrap_parens(ret.argument.as_ref()?))
        }
        other => Some(unwrap_parens(other.as_expression()?)),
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
                let key = prop_key_name(&prop.key)?;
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

/// Try to extract an AOT-fusable `jsxRenderer(...)` OR custom `c.setRenderer((content) => c.html(...))` middleware.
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

#[derive(Debug, Clone)]
enum BoundProp {
    /// A raw JS expression from caller props.
    Expr(String),
    /// An already-compiled HTML fragment (e.g. `children`).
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

fn parse_boolean_literal_str(expr_src: &str) -> Option<bool> {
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

fn is_guaranteed_boolean_expr_str(expr_src: &str) -> bool {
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

fn is_guaranteed_boolean_expr(expr: &Expression<'_>) -> bool {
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

fn contains_jsx_expr(expr: &Expression<'_>, jsx_fns: &HashSet<String>) -> bool {
    is_jsx_call(expr, jsx_fns)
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

/// Parse an expression string and substitute bound props from `env`.
fn resolve_expr_str_with_env(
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
                reps.push((sp.start as usize, sp.end as usize, format!("({s})")));
                true
            }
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

fn is_safe_raw_literal(expr: &Expression<'_>) -> bool {
    match unwrap_parens(expr) {
        Expression::NumericLiteral(_) => true,
        Expression::StringLiteral(s) => s.value.as_str().is_some_and(|st| {
            !st.bytes()
                .any(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
        }),
        _ => false,
    }
}

fn is_safe_raw_expr(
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

fn is_guaranteed_string_expr(expr_src: &str, expr: &Expression<'_>) -> bool {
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
        _ => false,
    }
}

fn extract_decode_param_var(expr_src: &str) -> Option<&str> {
    let t = expr_src.trim();
    let inner = t.strip_prefix("__pyris_decode(")?.strip_suffix(')')?;
    if inner.starts_with("__s") && inner[3..].bytes().all(|b| b.is_ascii_digit()) {
        Some(inner)
    } else {
        None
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

/// Check if an emitted HTML JS expression calls any non-builtin user function (which could throw).
fn expr_has_non_builtin_call(js_expr: &str) -> bool {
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
            let is_safe_builtin = matches!(
                &call.callee,
                Expression::Identifier(id)
                    if matches!(
                        id.name.as_str(),
                        "__pyris_hesc"
                            | "__pyris_hesc_dec"
                            | "__pyris_hchild"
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
            HtmlChunk::Conditional { cond, cons, alt } => {
                if let Some(HtmlChunk::Conditional {
                    cond: prev_cond,
                    cons: prev_cons,
                    alt: prev_alt,
                }) = merged.last_mut()
                {
                    if prev_cond == &cond {
                        prev_cons.extend(cons);
                        prev_alt.extend(alt);
                        continue;
                    }
                }
                merged.push(HtmlChunk::Conditional { cond, cons, alt });
            }
            other => merged.push(other),
        }
    }

    if merged.is_empty() {
        return CompiledHtml {
            js_expr: "\"\"".to_string(),
            is_static: true,
            needs_hesc: false,
            needs_hesc_dec: false,
            needs_hchild: false,
            needs_hmap: false,
            has_user_call: false,
            is_async: false,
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
                needs_hesc_dec: false,
                needs_hchild: false,
                needs_hmap: false,
                has_user_call: false,
                is_async: false,
                inlined_components,
                chunks: merged,
            };
        }
    }

    let mut needs_hesc = false;
    let mut needs_hesc_dec = false;
    let mut needs_hchild = false;
    let mut is_async = false;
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
            HtmlChunk::AsyncRaw(e) => {
                is_async = true;
                if !has_string_prefix {
                    parts.push("\"\"".to_string());
                    has_string_prefix = true;
                }
                parts.push(format!("({e})"));
            }
            HtmlChunk::DynamicEscaped(e) => {
                has_string_prefix = true;
                if let Some(param_var) = extract_decode_param_var(e) {
                    needs_hesc_dec = true;
                    needs_hesc = true;
                    parts.push(format!("__pyris_hesc_dec({param_var})"));
                } else {
                    needs_hesc = true;
                    parts.push(format!("__pyris_hesc({e})"));
                }
            }
            HtmlChunk::DynamicChild(e) => {
                needs_hesc = true;
                needs_hchild = true;
                has_string_prefix = true;
                parts.push(format!("__pyris_hchild({e})"));
            }
            HtmlChunk::Conditional { cond, cons, alt } => {
                let cons_html = finalize_chunks(cons.clone(), HashSet::new());
                let alt_html = finalize_chunks(alt.clone(), HashSet::new());
                if cons_html.is_async || alt_html.is_async {
                    is_async = true;
                }
                has_string_prefix = true;
                parts.push(format!(
                    "(({cond}) ? ({}) : ({}))",
                    cons_html.js_expr, alt_html.js_expr
                ));
            }
        }
    }

    let js_expr = parts.join(" + ");
    let needs_hmap = js_expr.contains("__pyris_hmap(");
    let needs_hchild = needs_hchild || js_expr.contains("__pyris_hchild(");
    let needs_hesc_dec = needs_hesc_dec || js_expr.contains("__pyris_hesc_dec(");
    let needs_hesc = needs_hesc || needs_hchild || needs_hesc_dec || js_expr.contains("__pyris_hesc(");
    let has_user_call = expr_has_non_builtin_call(&js_expr);
    CompiledHtml {
        js_expr,
        is_static: false,
        needs_hesc,
        needs_hesc_dec,
        needs_hchild,
        needs_hmap,
        has_user_call,
        is_async,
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
