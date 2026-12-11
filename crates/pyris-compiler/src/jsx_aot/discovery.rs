//! JSX runtime/component discovery, cross-file module registration, and import pruning predicates.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrayExpressionElement, ArrowFunctionBody, BindingPattern, Expression,
    ImportDeclarationSpecifier, ModuleExportName, ObjectPropertyKind, PropertyKey, Statement,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::AppIR;

use super::env::{is_jsx_call, prop_key_name, unwrap_parens};
use super::{ComponentParam, ComponentStmt, JsxContext, LocalComponent, contains_ident};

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
            ComponentStmt::IfReturn {
                cond_expr,
                ret_expr,
            } => {
                if !check_expr_str(cond_expr, &allowed, comp.is_async)
                    || !check_expr_str(ret_expr, &allowed, comp.is_async)
                {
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
            Statement::IfStatement(if_stmt) if if_stmt.alternate.is_none() => {
                let ret_arg = match &if_stmt.consequent {
                    Statement::ReturnStatement(rs) => rs.argument.as_ref()?,
                    Statement::BlockStatement(blk) if blk.body.len() == 1 => {
                        let Statement::ReturnStatement(rs) = &blk.body[0] else {
                            return None;
                        };
                        rs.argument.as_ref()?
                    }
                    _ => return None,
                };
                let ret_node = unwrap_parens(ret_arg);
                let is_valid_early = is_jsx_call(ret_node, jsx_fns)
                    || matches!(
                        ret_node,
                        Expression::NullLiteral(_)
                            | Expression::BooleanLiteral(_)
                            | Expression::StringLiteral(_)
                    )
                    || matches!(ret_node, Expression::Identifier(id) if id.name.as_str() == "undefined");
                if !is_valid_early {
                    return None;
                }
                let cond_sp = if_stmt.test.span();
                let ret_sp = ret_node.span();
                leading_stmts.push(ComponentStmt::IfReturn {
                    cond_expr: stmt_src[cond_sp.start as usize..cond_sp.end as usize].to_string(),
                    ret_expr: stmt_src[ret_sp.start as usize..ret_sp.end as usize].to_string(),
                });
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

pub(super) fn extract_single_return_arrow<'a>(body: &'a ArrowFunctionBody<'a>) -> Option<&'a Expression<'a>> {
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

pub(super) fn extract_component_param(pat: &BindingPattern<'_>, src: &str) -> Option<ComponentParam> {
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
