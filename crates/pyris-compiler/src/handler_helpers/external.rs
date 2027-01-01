//! Cross-file relative-imported `createFactory` / `createMiddleware` /
//! `defineMiddleware` / `defineHandler` / `createHandlers` / official middleware
//! factory & `export const` resolution.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, Declaration, ExportDefaultDeclarationKind, Expression, Function,
    ImportDeclarationSpecifier, ObjectMethodKind, ObjectPropertyKind, PropertyKey, Statement,
    UnaryOperator, VariableDeclarationKind,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use super::{
    adapt_define_handler_final, is_undefined_expr, strip_parens, ExternalBindings,
    ImportedFactorySpec,
};
use crate::analyzer::transpile_to_js;
use crate::ir::{ExternalConstValue, ImportedName};
use crate::jsx_aot::contains_ident;
use crate::project::{module_export_name_str, resolve_module_path};

// ---------------------------------------------------------------------------
// Cross-file relative-imported factory / middleware / handler resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExportedBinding {
    Mw(String),
    OfficialMw(String, Vec<(String, String)>),
    HandlerChain(Vec<String>),
    HandlerList(Vec<String>),
    Factory(ImportedFactorySpec),
    Const(ExternalConstValue),
}

#[derive(Debug, Clone, Default)]
struct ModuleExports {
    /// export name ("default" or named) -> binding
    exports: HashMap<String, ExportedBinding>,
    /// Named re-exports: exported_name -> (relative_source, imported_name)
    reexports: HashMap<String, (String, ImportedName)>,
    /// Wildcard re-exports: relative sources (`export * from "./..."`)
    wildcard_reexports: Vec<String>,
}

/// Resolve relative-imported self-contained Hono factory / middleware / handler bindings
/// for a source file located in `base_dir`.
pub fn collect_imported_handler_bindings(
    base_dir: &Path,
    entry_source: &str,
    entry_filename: &str,
) -> (ExternalBindings, HashSet<PathBuf>) {
    let mut out = ExternalBindings::default();
    let mut deps = HashSet::new();
    let mut synthetic_set: BTreeSet<(String, String)> = BTreeSet::new();
    let mut cache: HashMap<PathBuf, ModuleExports> = HashMap::new();

    let allocator = Allocator::default();
    let source_type = SourceType::from_path(entry_filename).unwrap_or_else(|_| SourceType::tsx());
    let parsed = Parser::new(&allocator, entry_source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        return (out, deps);
    }

    for stmt in &parsed.program.body {
        let Statement::ImportDeclaration(decl) = stmt else {
            continue;
        };
        let Some(src) = decl.source.value.as_str() else {
            continue;
        };
        if !src.starts_with("./") && !src.starts_with("../") {
            continue;
        }
        let Some(specs) = &decl.specifiers else {
            continue;
        };
        let Some(resolved) = resolve_module_path(base_dir, src) else {
            continue;
        };
        for spec in specs {
            let (local, imported) = match spec {
                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                    let imported_name = module_export_name_str(&s.imported).to_string();
                    (s.local.name.to_string(), ImportedName::Named(imported_name))
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                    (d.local.name.to_string(), ImportedName::Default)
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => continue,
            };
            let mut visiting = HashSet::new();
            if let Some(binding) =
                resolve_export_recursive(&resolved, &imported, &mut cache, &mut deps, &mut visiting)
            {
                match binding {
                    ExportedBinding::Mw(js) => {
                        out.mw_bindings.insert(local, js);
                    }
                    ExportedBinding::OfficialMw(js, imps) => {
                        out.mw_bindings.insert(local, js);
                        for imp in imps {
                            synthetic_set.insert(imp);
                        }
                    }
                    ExportedBinding::HandlerChain(chain) => {
                        out.handler_chain_bindings.insert(local, chain);
                    }
                    ExportedBinding::HandlerList(list) => {
                        out.handler_list_bindings.insert(local, list);
                    }
                    ExportedBinding::Factory(spec) => {
                        out.factories.insert(local, spec);
                    }
                    ExportedBinding::Const(val) => {
                        out.const_bindings.insert(local, val);
                    }
                }
            }
        }
    }

    out.synthetic_imports = synthetic_set.into_iter().collect();
    (out, deps)
}

fn resolve_export_recursive(
    file_path: &Path,
    target: &ImportedName,
    cache: &mut HashMap<PathBuf, ModuleExports>,
    deps: &mut HashSet<PathBuf>,
    visiting: &mut HashSet<PathBuf>,
) -> Option<ExportedBinding> {
    let canonical = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if !visiting.insert(canonical.clone()) {
        return None;
    }

    if !cache.contains_key(&canonical) {
        let Ok(raw_src) = fs::read_to_string(file_path) else {
            return None;
        };
        let filename = file_path.to_string_lossy().to_string();
        let Ok(js_src) = transpile_to_js(&raw_src, &filename) else {
            return None;
        };
        let dir = file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let seeded_consts =
            collect_module_relative_consts(dir, &js_src, cache, deps, visiting);
        let parsed_exports = extract_module_handler_exports_with_consts(&js_src, &seeded_consts);
        cache.insert(canonical.clone(), parsed_exports);
    }

    let key = match target {
        ImportedName::Default => "default",
        ImportedName::Named(n) => n.as_str(),
    };

    let mod_exports = cache.get(&canonical)?.clone();
    if let Some(binding) = mod_exports.exports.get(key) {
        deps.insert(canonical);
        return Some(binding.clone());
    }

    let dir = file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if let Some((re_src, re_name)) = mod_exports.reexports.get(key) {
        if let Some(next_path) = resolve_module_path(dir, re_src) {
            if let Some(b) = resolve_export_recursive(&next_path, re_name, cache, deps, visiting) {
                deps.insert(canonical);
                return Some(b);
            }
        }
    }

    if matches!(target, ImportedName::Named(_)) {
        for wild_src in &mod_exports.wildcard_reexports {
            if let Some(next_path) = resolve_module_path(dir, wild_src) {
                if let Some(b) = resolve_export_recursive(&next_path, target, cache, deps, visiting)
                {
                    deps.insert(canonical);
                    return Some(b);
                }
            }
        }
    }

    None
}

fn collect_module_relative_consts(
    base_dir: &Path,
    js_source: &str,
    cache: &mut HashMap<PathBuf, ModuleExports>,
    deps: &mut HashSet<PathBuf>,
    visiting: &mut HashSet<PathBuf>,
) -> HashMap<String, ExternalConstValue> {
    let mut out = HashMap::new();
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, js_source, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return out;
    }
    for stmt in &parsed.program.body {
        let Statement::ImportDeclaration(decl) = stmt else {
            continue;
        };
        let Some(src) = decl.source.value.as_str() else {
            continue;
        };
        if !src.starts_with("./") && !src.starts_with("../") {
            continue;
        }
        let Some(specs) = &decl.specifiers else {
            continue;
        };
        let Some(resolved) = resolve_module_path(base_dir, src) else {
            continue;
        };
        for spec in specs {
            let (local, imported) = match spec {
                ImportDeclarationSpecifier::ImportSpecifier(s) => (
                    s.local.name.to_string(),
                    ImportedName::Named(module_export_name_str(&s.imported).to_string()),
                ),
                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                    (d.local.name.to_string(), ImportedName::Default)
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => continue,
            };
            let mut sub_visiting = visiting.clone();
            if let Some(ExportedBinding::Const(cv)) =
                resolve_export_recursive(&resolved, &imported, cache, deps, &mut sub_visiting)
            {
                out.insert(local, cv);
            }
        }
    }
    out
}

#[cfg(test)]
fn extract_module_handler_exports(js_source: &str) -> ModuleExports {
    extract_module_handler_exports_with_consts(js_source, &HashMap::new())
}

fn extract_module_handler_exports_with_consts(
    js_source: &str,
    seeded_consts: &HashMap<String, ExternalConstValue>,
) -> ModuleExports {
    let mut result = ModuleExports::default();
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, js_source, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return result;
    }

    let mut factory_ctors: Vec<String> = Vec::new();
    let mut factory_class_ctors: Vec<String> = Vec::new();
    let mut mw_identity_fns: Vec<String> = Vec::new();
    let mut define_handler_fns: Vec<String> = Vec::new();
    let mut compose_handlers_fns: Vec<String> = Vec::new();

    let mut local_factories: HashMap<String, ImportedFactorySpec> = HashMap::new();
    let mut local_mw: HashMap<String, String> = HashMap::new();
    let mut local_chains: HashMap<String, Vec<String>> = HashMap::new();
    let mut local_lists: HashMap<String, Vec<String>> = HashMap::new();
    let mut local_plain_fns: HashMap<String, String> = HashMap::new();
    let mut official_mw_imports: HashMap<String, (String, String)> = HashMap::new();
    let mut local_official_mw: HashMap<String, (String, Vec<(String, String)>)> = HashMap::new();
    let mut local_const_values: HashMap<String, ExternalConstValue> = seeded_consts.clone();
    let mut private_idents: HashSet<String> = HashSet::new();
    let mut has_top_level_side_effect = false;

    // Pass 1: collect imports and top-level non-inlined declarations into `private_idents`.
    for stmt in &parsed.program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                let pkg = decl.source.value.as_str().unwrap_or("");
                if let Some(specs) = &decl.specifiers {
                    for spec in specs {
                        match spec {
                            ImportDeclarationSpecifier::ImportSpecifier(s) => {
                                let local = s.local.name.to_string();
                                let imported = module_export_name_str(&s.imported);
                                if pkg == "hono/factory" {
                                    match imported {
                                        "createFactory" => factory_ctors.push(local),
                                        "Factory" => factory_class_ctors.push(local),
                                        "createMiddleware" => mw_identity_fns.push(local),
                                        _ => {
                                            private_idents.insert(local);
                                        }
                                    }
                                } else if pkg == "hono/handler" {
                                    match imported {
                                        "defineMiddleware" => mw_identity_fns.push(local),
                                        "defineHandler" => define_handler_fns.push(local),
                                        "composeHandlers" => compose_handlers_fns.push(local),
                                        _ => {
                                            private_idents.insert(local);
                                        }
                                    }
                                } else {
                                    if crate::analyzer::is_known_pure_mw_pkg(pkg)
                                        && pkg != "hono/context-storage"
                                        && pkg != "@hono/zod-validator"
                                    {
                                        official_mw_imports.insert(
                                            local.clone(),
                                            (pkg.to_string(), imported.to_string()),
                                        );
                                    }
                                    private_idents.insert(local);
                                }
                            }
                            ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                                private_idents.insert(d.local.name.to_string());
                            }
                            ImportDeclarationSpecifier::ImportNamespaceSpecifier(n) => {
                                private_idents.insert(n.local.name.to_string());
                            }
                        }
                    }
                }
            }
            Statement::FunctionDeclaration(fd) => {
                if let Some(id) = &fd.id {
                    let name = id.name.as_str();
                    private_idents.insert(name.to_string());
                    if !crate::analyzer::has_reassignment(js_source, name) {
                        if let Some(fn_js) = extract_plain_function_js(fd, js_source) {
                            local_plain_fns.insert(name.to_string(), fn_js);
                        }
                    }
                }
            }
            Statement::ClassDeclaration(cd) => {
                if let Some(id) = &cd.id {
                    private_idents.insert(id.name.to_string());
                }
            }
            Statement::ExportFromDeclaration(ef) => {
                if let Some(src) = ef.source.value.as_str() {
                    if src.starts_with("./") || src.starts_with("../") {
                        for spec in &ef.specifiers {
                            let local = module_export_name_str(&spec.local);
                            let exported = module_export_name_str(&spec.exported).to_string();
                            let imp = if local == "default" {
                                ImportedName::Default
                            } else {
                                ImportedName::Named(local.to_string())
                            };
                            result.reexports.insert(exported, (src.to_string(), imp));
                        }
                    }
                }
            }
            Statement::ExportAllDeclaration(ea) => {
                if let Some(src) = ea.source.value.as_str() {
                    if src.starts_with("./") || src.starts_with("../") {
                        result.wildcard_reexports.push(src.to_string());
                    }
                }
            }
            Statement::ExpressionStatement(_)
            | Statement::IfStatement(_)
            | Statement::ForStatement(_)
            | Statement::ForInStatement(_)
            | Statement::ForOfStatement(_)
            | Statement::WhileStatement(_)
            | Statement::DoWhileStatement(_)
            | Statement::SwitchStatement(_)
            | Statement::TryStatement(_)
            | Statement::ThrowStatement(_)
            | Statement::WithStatement(_)
            | Statement::LabeledStatement(_)
            | Statement::BlockStatement(_) => {
                has_top_level_side_effect = true;
            }
            _ => {}
        }
    }

    // Pass 2: walk variable declarations & exports in order.
    let mut pending_exports: Vec<(String, ExportedBinding)> = Vec::new();
    let mut plain_pending_exports: Vec<(String, ExportedBinding)> = Vec::new();
    for stmt in &parsed.program.body {
        let (var_decl, is_exported) = match stmt {
            Statement::VariableDeclaration(vd) => (vd, false),
            Statement::ExportDeclaration(ed) => match &ed.declaration {
                Declaration::VariableDeclaration(vd) => (vd, true),
                Declaration::FunctionDeclaration(fd) => {
                    if let Some(id) = &fd.id {
                        let name = id.name.as_str();
                        private_idents.insert(name.to_string());
                        if !crate::analyzer::has_reassignment(js_source, name) {
                            if let Some(fn_js) = extract_plain_function_js(fd, js_source) {
                                local_plain_fns.insert(name.to_string(), fn_js.clone());
                                plain_pending_exports
                                    .push((name.to_string(), ExportedBinding::Mw(fn_js)));
                            }
                        }
                    }
                    continue;
                }
                Declaration::ClassDeclaration(cd) => {
                    if let Some(id) = &cd.id {
                        private_idents.insert(id.name.to_string());
                    }
                    continue;
                }
                _ => continue,
            },
            Statement::ExportNamedDeclaration(en) => {
                for spec in &en.specifiers {
                    let local = module_export_name_str(&spec.local);
                    let exported = module_export_name_str(&spec.exported).to_string();
                    if let Some(js) = local_mw.get(local) {
                        pending_exports.push((exported, ExportedBinding::Mw(js.clone())));
                    } else if let Some(ch) = local_chains.get(local) {
                        pending_exports
                            .push((exported, ExportedBinding::HandlerChain(ch.clone())));
                    } else if let Some(ls) = local_lists.get(local) {
                        pending_exports.push((exported, ExportedBinding::HandlerList(ls.clone())));
                    } else if let Some(f) = local_factories.get(local) {
                        pending_exports.push((exported, ExportedBinding::Factory(f.clone())));
                    } else if let Some((js, imps)) = local_official_mw.get(local) {
                        plain_pending_exports.push((
                            exported,
                            ExportedBinding::OfficialMw(js.clone(), imps.clone()),
                        ));
                    } else if let Some(js) = local_plain_fns.get(local) {
                        plain_pending_exports.push((exported, ExportedBinding::Mw(js.clone())));
                    } else if let Some(cv) = local_const_values.get(local) {
                        plain_pending_exports.push((exported, ExportedBinding::Const(cv.clone())));
                    }
                }
                continue;
            }
            Statement::ExportDefaultDeclaration(ed) => {
                match &ed.declaration {
                    ExportDefaultDeclarationKind::Identifier(id) => {
                        let local = id.name.as_str();
                        if let Some(js) = local_mw.get(local) {
                            pending_exports
                                .push(("default".to_string(), ExportedBinding::Mw(js.clone())));
                        } else if let Some(ch) = local_chains.get(local) {
                            pending_exports.push((
                                "default".to_string(),
                                ExportedBinding::HandlerChain(ch.clone()),
                            ));
                        } else if let Some(ls) = local_lists.get(local) {
                            pending_exports.push((
                                "default".to_string(),
                                ExportedBinding::HandlerList(ls.clone()),
                            ));
                        } else if let Some(f) = local_factories.get(local) {
                            pending_exports
                                .push(("default".to_string(), ExportedBinding::Factory(f.clone())));
                        } else if let Some((js, imps)) = local_official_mw.get(local) {
                            plain_pending_exports.push((
                                "default".to_string(),
                                ExportedBinding::OfficialMw(js.clone(), imps.clone()),
                            ));
                        } else if let Some(js) = local_plain_fns.get(local) {
                            plain_pending_exports
                                .push(("default".to_string(), ExportedBinding::Mw(js.clone())));
                        } else if let Some(cv) = local_const_values.get(local) {
                            plain_pending_exports
                                .push(("default".to_string(), ExportedBinding::Const(cv.clone())));
                        }
                    }
                    ExportDefaultDeclarationKind::CallExpression(call) => {
                        if let Some((js, imps)) = try_extract_official_mw_call_from_call(
                            call,
                            js_source,
                            &official_mw_imports,
                            &local_mw,
                            &local_plain_fns,
                            &local_official_mw,
                            &local_const_values,
                        ) {
                            plain_pending_exports
                                .push(("default".to_string(), ExportedBinding::OfficialMw(js, imps)));
                        }
                    }
                    ExportDefaultDeclarationKind::ArrowFunctionExpression(arrow) => {
                        let span = arrow.span;
                        let js = js_source[span.start as usize..span.end as usize]
                            .trim()
                            .to_string();
                        plain_pending_exports
                            .push(("default".to_string(), ExportedBinding::Mw(js)));
                    }
                    ExportDefaultDeclarationKind::FunctionDeclaration(fd) => {
                        let name_reassigned = fd
                            .id
                            .as_ref()
                            .is_some_and(|id| {
                                private_idents.insert(id.name.to_string());
                                crate::analyzer::has_reassignment(js_source, id.name.as_str())
                            });
                        if !name_reassigned {
                            if let Some(js) = extract_plain_function_js(fd, js_source) {
                                plain_pending_exports
                                    .push(("default".to_string(), ExportedBinding::Mw(js)));
                            }
                        }
                    }
                    ExportDefaultDeclarationKind::FunctionExpression(fe) => {
                        if let Some(js) = extract_plain_function_js(fe, js_source) {
                            plain_pending_exports
                                .push(("default".to_string(), ExportedBinding::Mw(js)));
                        }
                    }
                    other => {
                        if let Some(expr) = other.as_expression() {
                            if let Some(cv) = try_extract_const_value(expr, &local_const_values) {
                                plain_pending_exports
                                    .push(("default".to_string(), ExportedBinding::Const(cv)));
                            }
                        }
                    }
                }
                continue;
            }
            _ => continue,
        };

        if var_decl.kind != VariableDeclarationKind::Const || var_decl.declarations.len() != 1 {
            for decl in &var_decl.declarations {
                if let BindingPattern::BindingIdentifier(id) = &decl.id {
                    private_idents.insert(id.name.to_string());
                }
                if decl.init.as_ref().is_some_and(expr_may_have_side_effect) {
                    has_top_level_side_effect = true;
                }
            }
            continue;
        }
        let decl = &var_decl.declarations[0];
        let BindingPattern::BindingIdentifier(id) = &decl.id else {
            continue;
        };
        let var_name = id.name.to_string();
        let Some(init) = &decl.init else {
            private_idents.insert(var_name);
            continue;
        };

        // 1. createFactory(...) / new Factory(...)
        if let Some(spec) = try_extract_factory_spec(
            init,
            js_source,
            &factory_ctors,
            &factory_class_ctors,
        ) {
            local_factories.insert(var_name.clone(), spec.clone());
            if is_exported {
                pending_exports.push((var_name, ExportedBinding::Factory(spec)));
            }
            continue;
        }

        // 2. createMiddleware(fn) / defineMiddleware(fn) / factory.createMiddleware(fn) / factory.defineMiddleware(fn)
        if let Some(mw_js) = try_unwrap_mw_identity(
            init,
            js_source,
            &mw_identity_fns,
            &local_factories,
            &local_mw,
        ) {
            local_mw.insert(var_name.clone(), mw_js.clone());
            if is_exported {
                pending_exports.push((var_name, ExportedBinding::Mw(mw_js)));
            }
            continue;
        }

        // 3. defineHandler(...) / factory.defineHandler(...) / composeHandlers(...)
        if let Some(chain) = try_extract_handler_chain(
            init,
            js_source,
            &define_handler_fns,
            &compose_handlers_fns,
            &mw_identity_fns,
            &local_factories,
            &local_mw,
            &local_chains,
            &local_lists,
        ) {
            local_chains.insert(var_name.clone(), chain.clone());
            if is_exported {
                pending_exports.push((var_name, ExportedBinding::HandlerChain(chain)));
            }
            continue;
        }

        // 4. factory.createHandlers(...)
        if let Some(list) = try_extract_create_handlers_list(
            init,
            js_source,
            &define_handler_fns,
            &compose_handlers_fns,
            &mw_identity_fns,
            &local_factories,
            &local_mw,
            &local_chains,
            &local_lists,
        ) {
            local_lists.insert(var_name.clone(), list.clone());
            if is_exported {
                pending_exports.push((var_name, ExportedBinding::HandlerList(list)));
            }
            continue;
        }

        // 4b. Pure official Hono middleware / hono/combine factory calls
        // (rewritten to collision-free `__pyris_ext_<imported>` aliases).
        if let Some((mw_js, imps)) = try_extract_official_mw_call(
            init,
            js_source,
            &official_mw_imports,
            &local_mw,
            &local_plain_fns,
            &local_official_mw,
            &local_const_values,
        ) {
            local_official_mw.insert(var_name.clone(), (mw_js.clone(), imps.clone()));
            if is_exported {
                plain_pending_exports.push((
                    var_name.clone(),
                    ExportedBinding::OfficialMw(mw_js, imps),
                ));
            }
            private_idents.insert(var_name);
            continue;
        }

        // 5. Plain `const fn = (c) => ...` / `const fn = function(c) { ... }`
        // Always record `var_name` in `private_idents` so no other exported function
        // calling this local helper is falsely treated as self-contained.
        if let Some(fn_js) = extract_plain_const_fn_js(init, js_source) {
            local_plain_fns.insert(var_name.clone(), fn_js.clone());
            if is_exported {
                plain_pending_exports.push((var_name.clone(), ExportedBinding::Mw(fn_js)));
            }
        } else if let Some(cv) = try_extract_const_value(init, &local_const_values) {
            let mutated_arr = matches!(cv, ExternalConstValue::StrArray(_))
                && crate::codegen::source_mutates_const_array(js_source, &var_name);
            if !mutated_arr {
                local_const_values.insert(var_name.clone(), cv.clone());
                if is_exported {
                    plain_pending_exports.push((var_name.clone(), ExportedBinding::Const(cv)));
                }
            }
        } else if expr_may_have_side_effect(init) {
            has_top_level_side_effect = true;
        }

        private_idents.insert(var_name);
    }

    if !has_top_level_side_effect {
        pending_exports.extend(plain_pending_exports);
    }

    // Filter out any exported binding that references a module-private identifier
    // (guarantees zero ReferenceError when inlined into another module).
    for (name, binding) in pending_exports {
        let is_clean = match &binding {
            ExportedBinding::Mw(js) | ExportedBinding::OfficialMw(js, _) => {
                !references_any(js, &private_idents)
            }
            ExportedBinding::HandlerChain(xs) | ExportedBinding::HandlerList(xs) => {
                xs.iter().all(|js| !references_any(js, &private_idents))
            }
            ExportedBinding::Factory(spec) => match &spec.init_app_js {
                Some(js) => !references_any(js, &private_idents),
                None => true,
            },
            ExportedBinding::Const(_) => true,
        };
        if is_clean {
            result.exports.insert(name, binding);
        }
    }

    result
}

fn references_any(code: &str, idents: &HashSet<String>) -> bool {
    idents.iter().any(|id| contains_ident(code, id))
}

fn try_extract_const_value(
    expr: &Expression<'_>,
    locals: &HashMap<String, ExternalConstValue>,
) -> Option<ExternalConstValue> {
    use oxc_ast::ast::BinaryOperator;
    match expr {
        Expression::StringLiteral(s) => {
            Some(ExternalConstValue::Str(s.value.as_str()?.to_string()))
        }
        Expression::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => {
            Some(ExternalConstValue::Str(
                t.quasis[0].value.cooked.as_ref()?.as_str()?.to_string(),
            ))
        }
        Expression::NumericLiteral(n) => {
            if n.value >= 0.0 && n.value.fract() == 0.0 && n.value <= (u64::MAX as f64) {
                Some(ExternalConstValue::U64(n.value as u64))
            } else {
                None
            }
        }
        Expression::BinaryExpression(b) => {
            let ExternalConstValue::U64(l) = try_extract_const_value(&b.left, locals)? else {
                return None;
            };
            let ExternalConstValue::U64(r) = try_extract_const_value(&b.right, locals)? else {
                return None;
            };
            let val = match b.operator {
                BinaryOperator::Multiplication => l.checked_mul(r)?,
                BinaryOperator::Addition => l.checked_add(r)?,
                BinaryOperator::Subtraction => l.checked_sub(r)?,
                BinaryOperator::Division if r != 0 && l % r == 0 => l / r,
                _ => return None,
            };
            Some(ExternalConstValue::U64(val))
        }
        Expression::ArrayExpression(arr) => {
            let mut items = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                let ExternalConstValue::Str(s) =
                    try_extract_const_value(el.as_expression()?, locals)?
                else {
                    return None;
                };
                items.push(s);
            }
            Some(ExternalConstValue::StrArray(items))
        }
        Expression::Identifier(id) => locals.get(id.name.as_str()).cloned(),
        Expression::ParenthesizedExpression(p) => try_extract_const_value(&p.expression, locals),
        Expression::TSAsExpression(t) => try_extract_const_value(&t.expression, locals),
        Expression::TSSatisfiesExpression(t) => try_extract_const_value(&t.expression, locals),
        _ => None,
    }
}

fn extract_plain_function_js(func: &Function<'_>, source: &str) -> Option<String> {
    if func.generator {
        return None;
    }
    let raw = source[func.span.start as usize..func.span.end as usize].trim();
    if let Some(id) = &func.id {
        let name = id.name.as_str();
        let after_id = &source[id.span.end as usize..func.span.end as usize];
        if contains_ident(after_id, name) {
            return None;
        }
        let prefix = if func.r#async { "async function" } else { "function" };
        Some(format!("{prefix}{after_id}"))
    } else {
        Some(raw.to_string())
    }
}

fn extract_plain_const_fn_js(init: &Expression<'_>, source: &str) -> Option<String> {
    match strip_parens(init) {
        Expression::ArrowFunctionExpression(arrow) => {
            let span = arrow.span;
            Some(
                source[span.start as usize..span.end as usize]
                    .trim()
                    .to_string(),
            )
        }
        Expression::FunctionExpression(fe) => extract_plain_function_js(fe, source),
        _ => None,
    }
}

fn expr_may_have_side_effect(expr: &Expression<'_>) -> bool {
    matches!(
        strip_parens(expr),
        Expression::CallExpression(_)
            | Expression::NewExpression(_)
            | Expression::AwaitExpression(_)
            | Expression::TaggedTemplateExpression(_)
            | Expression::AssignmentExpression(_)
            | Expression::UpdateExpression(_)
            | Expression::SequenceExpression(_)
    )
}

fn try_extract_official_mw_call(
    expr: &Expression<'_>,
    source: &str,
    official_mw_imports: &HashMap<String, (String, String)>,
    local_mw: &HashMap<String, String>,
    local_plain_fns: &HashMap<String, String>,
    local_official_mw: &HashMap<String, (String, Vec<(String, String)>)>,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<(String, Vec<(String, String)>)> {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return None;
    };
    try_extract_official_mw_call_from_call(
        call,
        source,
        official_mw_imports,
        local_mw,
        local_plain_fns,
        local_official_mw,
        local_consts,
    )
}

fn try_extract_official_mw_call_from_call(
    call: &CallExpression<'_>,
    source: &str,
    official_mw_imports: &HashMap<String, (String, String)>,
    local_mw: &HashMap<String, String>,
    local_plain_fns: &HashMap<String, String>,
    local_official_mw: &HashMap<String, (String, Vec<(String, String)>)>,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<(String, Vec<(String, String)>)> {
    let Expression::Identifier(callee_id) = strip_parens(&call.callee) else {
        return None;
    };
    let (pkg, imported) = official_mw_imports.get(callee_id.name.as_str())?;
    let mut required = vec![(pkg.clone(), imported.clone())];

    if pkg == "hono/combine" {
        let mut rendered_args = Vec::with_capacity(call.arguments.len());
        for (idx, arg) in call.arguments.iter().enumerate() {
            let expr = arg.as_expression()?;
            if imported == "except" && idx == 0 {
                let cond_js =
                    resolve_combine_cond_arg(expr, source, local_mw, local_plain_fns, local_consts)?;
                rendered_args.push(cond_js);
            } else {
                let (mw_js, sub_imps) = resolve_combine_mw_arg(
                    expr,
                    source,
                    official_mw_imports,
                    local_mw,
                    local_plain_fns,
                    local_official_mw,
                    local_consts,
                )?;
                rendered_args.push(mw_js);
                required.extend(sub_imps);
            }
        }
        return Some((
            format!("__pyris_ext_{imported}({})", rendered_args.join(", ")),
            required,
        ));
    }

    let mut rendered_args = Vec::with_capacity(call.arguments.len());
    for arg in &call.arguments {
        let expr = arg.as_expression()?;
        rendered_args.push(render_official_arg_expr(expr, source, local_consts)?);
    }
    Some((
        format!("__pyris_ext_{imported}({})", rendered_args.join(", ")),
        required,
    ))
}

fn format_const_value_js(val: &ExternalConstValue) -> String {
    match val {
        ExternalConstValue::Str(s) => format!("{s:?}"),
        ExternalConstValue::U64(n) => n.to_string(),
        ExternalConstValue::StrArray(xs) => {
            let elems: Vec<String> = xs.iter().map(|s| format!("{s:?}")).collect();
            format!("[{}]", elems.join(", "))
        }
    }
}

fn render_official_arg_expr(
    expr: &Expression<'_>,
    source: &str,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<String> {
    if let Some(cv) = try_extract_const_value(expr, local_consts) {
        return Some(format_const_value_js(&cv));
    }
    match strip_parens(expr) {
        Expression::ObjectExpression(obj) => {
            let mut props = Vec::with_capacity(obj.properties.len());
            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    return None;
                };
                let key_js = if let Some(ke) = p.key.as_expression() {
                    format!("[{}]", render_official_arg_expr(ke, source, local_consts)?)
                } else {
                    let ksp = p.key.span();
                    source[ksp.start as usize..ksp.end as usize].trim().to_string()
                };
                let val_js = render_official_arg_expr(&p.value, source, local_consts)?;
                props.push(format!("{key_js}: {val_js}"));
            }
            Some(format!("{{ {} }}", props.join(", ")))
        }
        Expression::ArrayExpression(arr) => {
            let mut elems = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                elems.push(render_official_arg_expr(el.as_expression()?, source, local_consts)?);
            }
            Some(format!("[{}]", elems.join(", ")))
        }
        _ => {
            if !is_pure_official_arg_expr(expr) {
                return None;
            }
            let sp = expr.span();
            Some(source[sp.start as usize..sp.end as usize].trim().to_string())
        }
    }
}

fn resolve_combine_mw_arg(
    expr: &Expression<'_>,
    source: &str,
    official_mw_imports: &HashMap<String, (String, String)>,
    local_mw: &HashMap<String, String>,
    local_plain_fns: &HashMap<String, String>,
    local_official_mw: &HashMap<String, (String, Vec<(String, String)>)>,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<(String, Vec<(String, String)>)> {
    match strip_parens(expr) {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if let Some((js, imps)) = local_official_mw.get(name) {
                return Some((js.clone(), imps.clone()));
            }
            if let Some(js) = local_mw.get(name).or_else(|| local_plain_fns.get(name)) {
                return Some((js.clone(), Vec::new()));
            }
            None
        }
        Expression::CallExpression(call) => try_extract_official_mw_call_from_call(
            call,
            source,
            official_mw_imports,
            local_mw,
            local_plain_fns,
            local_official_mw,
            local_consts,
        ),
        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => {
            let sp = expr.span();
            Some((
                source[sp.start as usize..sp.end as usize].trim().to_string(),
                Vec::new(),
            ))
        }
        _ => None,
    }
}

fn resolve_combine_cond_arg(
    expr: &Expression<'_>,
    source: &str,
    local_mw: &HashMap<String, String>,
    local_plain_fns: &HashMap<String, String>,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<String> {
    match strip_parens(expr) {
        Expression::Identifier(id) => {
            if let Some(ExternalConstValue::Str(s)) = local_consts.get(id.name.as_str()) {
                return Some(format!("{s:?}"));
            }
            local_plain_fns
                .get(id.name.as_str())
                .or_else(|| local_mw.get(id.name.as_str()))
                .cloned()
        }
        Expression::StringLiteral(_)
        | Expression::ArrowFunctionExpression(_)
        | Expression::FunctionExpression(_) => {
            let sp = expr.span();
            Some(source[sp.start as usize..sp.end as usize].trim().to_string())
        }
        Expression::ArrayExpression(arr) => {
            let mut elems = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                let e = el.as_expression()?;
                elems.push(resolve_combine_cond_arg(
                    e,
                    source,
                    local_mw,
                    local_plain_fns,
                    local_consts,
                )?);
            }
            Some(format!("[{}]", elems.join(", ")))
        }
        _ => None,
    }
}

fn is_pure_official_arg_expr(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::Identifier(_)
        | Expression::ArrowFunctionExpression(_)
        | Expression::FunctionExpression(_) => true,
        Expression::TemplateLiteral(tpl) => {
            tpl.expressions.iter().all(is_pure_official_arg_expr)
        }
        Expression::ArrayExpression(arr) => arr
            .elements
            .iter()
            .all(|el| el.as_expression().is_some_and(is_pure_official_arg_expr)),
        Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return false;
            };
            p.key
                .as_expression()
                .is_none_or(is_pure_official_arg_expr)
                && is_pure_official_arg_expr(&p.value)
        }),
        Expression::UnaryExpression(u) => {
            matches!(
                u.operator,
                UnaryOperator::UnaryNegation
                    | UnaryOperator::UnaryPlus
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::Void
            ) && is_pure_official_arg_expr(&u.argument)
        }
        Expression::BinaryExpression(b) => {
            is_pure_official_arg_expr(&b.left) && is_pure_official_arg_expr(&b.right)
        }
        _ => false,
    }
}

fn try_extract_factory_spec(
    expr: &Expression<'_>,
    source: &str,
    factory_ctors: &[String],
    factory_class_ctors: &[String],
) -> Option<ImportedFactorySpec> {
    let args = match strip_parens(expr) {
        Expression::CallExpression(call) => {
            let Expression::Identifier(id) = strip_parens(&call.callee) else {
                return None;
            };
            if !factory_ctors.iter().any(|c| c == id.name.as_str()) {
                return None;
            }
            &call.arguments
        }
        Expression::NewExpression(ne) => {
            let Expression::Identifier(id) = strip_parens(&ne.callee) else {
                return None;
            };
            if !factory_class_ctors.iter().any(|c| c == id.name.as_str()) {
                return None;
            }
            &ne.arguments
        }
        _ => return None,
    };

    if args.is_empty() {
        return Some(ImportedFactorySpec::default());
    }
    if args.len() > 1 {
        return None;
    }
    let arg_expr = args[0].as_expression()?;
    if is_undefined_expr(arg_expr) {
        return Some(ImportedFactorySpec::default());
    }
    let Expression::ObjectExpression(obj) = strip_parens(arg_expr) else {
        return None;
    };
    let mut default_strict = None;
    let mut init_app_js = None;
    for prop in &obj.properties {
        match prop {
            ObjectPropertyKind::ObjectProperty(p) => {
                let key = match &p.key {
                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                    PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                        s.value.as_str()?
                    }
                    _ => return None,
                };
                match key {
                    "defaultAppOptions" => {
                        if let Expression::ObjectExpression(inner) = strip_parens(&p.value) {
                            for ip in &inner.properties {
                                if let ObjectPropertyKind::ObjectProperty(iprop) = ip {
                                    let ikey = match &iprop.key {
                                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                        PropertyKey::StaticStringLiteral(s)
                                        | PropertyKey::StringLiteral(s) => match s.value.as_str() {
                                            Some(v) => v,
                                            None => continue,
                                        },
                                        _ => continue,
                                    };
                                    if ikey == "strict" {
                                        if let Expression::BooleanLiteral(b) =
                                            strip_parens(&iprop.value)
                                        {
                                            default_strict = Some(b.value);
                                        }
                                    }
                                }
                            }
                        } else if !is_undefined_expr(&p.value) {
                            return None;
                        }
                    }
                    "initApp" => {
                        if !is_undefined_expr(&p.value) {
                            let sp = p.value.span();
                            init_app_js = Some(
                                source[sp.start as usize..sp.end as usize]
                                    .trim()
                                    .to_string(),
                            );
                        }
                    }
                    _ => return None,
                }
            }
            ObjectPropertyKind::MethodProperty(m) => {
                let key = match &m.key {
                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                    PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                        s.value.as_str()?
                    }
                    _ => return None,
                };
                if key == "initApp" && m.kind == ObjectMethodKind::Method {
                    let func: &Function<'_> = &m.value;
                    let psp = func.params.span;
                    let bsp = func.body.as_ref()?.span;
                    let params_src = source[psp.start as usize..psp.end as usize].trim();
                    let body_src = source[bsp.start as usize..bsp.end as usize].trim();
                    init_app_js = Some(format!("function{params_src} {body_src}"));
                } else {
                    return None;
                }
            }
            ObjectPropertyKind::SpreadProperty(_) => return None,
        }
    }
    Some(ImportedFactorySpec {
        default_strict,
        init_app_js,
    })
}

fn try_unwrap_mw_identity(
    expr: &Expression<'_>,
    source: &str,
    mw_identity_fns: &[String],
    local_factories: &HashMap<String, ImportedFactorySpec>,
    local_mw: &HashMap<String, String>,
) -> Option<String> {
    let mut cur = strip_parens(expr);
    let mut unwrapped_any = false;
    for _ in 0..8 {
        let Expression::CallExpression(call) = cur else {
            break;
        };
        if call.arguments.len() != 1 {
            break;
        }
        let Some(inner) = call.arguments[0].as_expression() else {
            break;
        };
        let is_id = match strip_parens(&call.callee) {
            Expression::Identifier(id) => mw_identity_fns.iter().any(|f| f == id.name.as_str()),
            Expression::StaticMemberExpression(member) => {
                matches!(
                    member.property.name.as_str(),
                    "createMiddleware" | "defineMiddleware"
                ) && matches!(
                    strip_parens(&member.object),
                    Expression::Identifier(id) if local_factories.contains_key(id.name.as_str())
                )
            }
            _ => false,
        };
        if is_id {
            cur = strip_parens(inner);
            unwrapped_any = true;
        } else {
            break;
        }
    }
    if !unwrapped_any {
        return None;
    }
    if let Expression::Identifier(id) = cur {
        if let Some(js) = local_mw.get(id.name.as_str()) {
            return Some(js.clone());
        }
    }
    let sp = cur.span();
    Some(source[sp.start as usize..sp.end as usize].trim().to_string())
}

#[allow(clippy::too_many_arguments)]
fn resolve_single_handler(
    expr: &Expression<'_>,
    source: &str,
    define_handler_fns: &[String],
    compose_handlers_fns: &[String],
    mw_identity_fns: &[String],
    local_factories: &HashMap<String, ImportedFactorySpec>,
    local_mw: &HashMap<String, String>,
    local_chains: &HashMap<String, Vec<String>>,
    local_lists: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    if let Some(chain) = try_extract_handler_chain(
        expr,
        source,
        define_handler_fns,
        compose_handlers_fns,
        mw_identity_fns,
        local_factories,
        local_mw,
        local_chains,
        local_lists,
    ) {
        return chain;
    }
    if let Some(mw) = try_unwrap_mw_identity(expr, source, mw_identity_fns, local_factories, local_mw)
    {
        return vec![mw];
    }
    let stripped = strip_parens(expr);
    if let Expression::Identifier(id) = stripped {
        if let Some(js) = local_mw.get(id.name.as_str()) {
            return vec![js.clone()];
        }
        if let Some(ch) = local_chains.get(id.name.as_str()) {
            return ch.clone();
        }
    }
    let sp = stripped.span();
    vec![source[sp.start as usize..sp.end as usize].trim().to_string()]
}

#[allow(clippy::too_many_arguments)]
fn try_extract_handler_chain(
    expr: &Expression<'_>,
    source: &str,
    define_handler_fns: &[String],
    compose_handlers_fns: &[String],
    mw_identity_fns: &[String],
    local_factories: &HashMap<String, ImportedFactorySpec>,
    local_mw: &HashMap<String, String>,
    local_chains: &HashMap<String, Vec<String>>,
    local_lists: &HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return None;
    };
    if call.arguments.is_empty() {
        return None;
    }
    let is_define = match strip_parens(&call.callee) {
        Expression::Identifier(id) => define_handler_fns.iter().any(|f| f == id.name.as_str()),
        Expression::StaticMemberExpression(member) => {
            member.property.name.as_str() == "defineHandler"
                && matches!(
                    strip_parens(&member.object),
                    Expression::Identifier(id) if local_factories.contains_key(id.name.as_str())
                )
        }
        _ => false,
    };
    let is_compose = match strip_parens(&call.callee) {
        Expression::Identifier(id) => compose_handlers_fns.iter().any(|f| f == id.name.as_str()),
        _ => false,
    };
    if !is_define && !is_compose {
        return None;
    }

    if is_define {
        // Form 2 (`defineHandler({ param, query, ... })`) starts with an ObjectExpression — bail out.
        let first_expr = call.arguments[0].as_expression()?;
        if matches!(strip_parens(first_expr), Expression::ObjectExpression(_)) {
            return None;
        }
        let last_idx = call.arguments.len() - 1;
        let final_expr = call.arguments[last_idx].as_expression()?;
        let adapted_final = adapt_define_handler_final(final_expr, source)?;
        let mut out = Vec::new();
        for arg in &call.arguments[..last_idx] {
            match arg {
                Argument::SpreadElement(spread) => {
                    if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                        if let Some(items) = local_lists.get(id.name.as_str()) {
                            out.extend(items.iter().cloned());
                            continue;
                        }
                    }
                    return None;
                }
                other => {
                    let e = other.as_expression()?;
                    out.extend(resolve_single_handler(
                        e,
                        source,
                        define_handler_fns,
                        compose_handlers_fns,
                        mw_identity_fns,
                        local_factories,
                        local_mw,
                        local_chains,
                        local_lists,
                    ));
                }
            }
        }
        out.push(adapted_final);
        Some(out)
    } else {
        let mut out = Vec::new();
        for arg in &call.arguments {
            match arg {
                Argument::SpreadElement(spread) => {
                    if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                        if let Some(items) = local_lists.get(id.name.as_str()) {
                            out.extend(items.iter().cloned());
                            continue;
                        }
                    }
                    return None;
                }
                other => {
                    let e = other.as_expression()?;
                    out.extend(resolve_single_handler(
                        e,
                        source,
                        define_handler_fns,
                        compose_handlers_fns,
                        mw_identity_fns,
                        local_factories,
                        local_mw,
                        local_chains,
                        local_lists,
                    ));
                }
            }
        }
        Some(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn try_extract_create_handlers_list(
    expr: &Expression<'_>,
    source: &str,
    define_handler_fns: &[String],
    compose_handlers_fns: &[String],
    mw_identity_fns: &[String],
    local_factories: &HashMap<String, ImportedFactorySpec>,
    local_mw: &HashMap<String, String>,
    local_chains: &HashMap<String, Vec<String>>,
    local_lists: &HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return None;
    };
    let Expression::StaticMemberExpression(member) = strip_parens(&call.callee) else {
        return None;
    };
    if member.property.name.as_str() != "createHandlers" {
        return None;
    }
    let is_tracked = matches!(
        strip_parens(&member.object),
        Expression::Identifier(id) if local_factories.contains_key(id.name.as_str())
    );
    if !is_tracked {
        return None;
    }
    let mut out = Vec::new();
    for arg in &call.arguments {
        match arg {
            Argument::SpreadElement(spread) => {
                if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                    if let Some(items) = local_lists.get(id.name.as_str()) {
                        out.extend(items.iter().cloned());
                        continue;
                    }
                }
                return None;
            }
            other => {
                let e = other.as_expression()?;
                if is_undefined_expr(e) {
                    continue;
                }
                out.extend(resolve_single_handler(
                    e,
                    source,
                    define_handler_fns,
                    compose_handlers_fns,
                    mw_identity_fns,
                    local_factories,
                    local_mw,
                    local_chains,
                    local_lists,
                ));
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_pure_plain_exports_and_rejects_unsound_bindings() {
        let src = r#"
const SECRET = "s";
const helper = (x) => x.toUpperCase();
export const pureArrow = (c) => c.text("ok");
export const usesPrivateConst = (c) => c.text(SECRET);
export const usesHelper = (c) => c.text(helper("hi"));
export async function pureFn(c) { return c.json({ ok: true }); }
export function recursiveFn(c) { return recursiveFn(c); }
function hoistedFn(c) { return c.text("hoisted"); }
export { hoistedFn };
export default (c) => c.text("def");
"#;
        let out = extract_module_handler_exports(src);
        assert!(out.exports.contains_key("pureArrow"));
        assert!(out.exports.contains_key("pureFn"));
        assert!(out.exports.contains_key("hoistedFn"));
        assert!(out.exports.contains_key("default"));
        assert!(!out.exports.contains_key("usesPrivateConst"));
        assert!(!out.exports.contains_key("usesHelper"));
        assert!(!out.exports.contains_key("recursiveFn"));
    }

    #[test]
    fn suppresses_plain_exports_when_module_has_top_level_side_effect() {
        let src_stmt = r#"
console.log("init");
export const pureArrow = (c) => c.text("ok");
"#;
        assert!(extract_module_handler_exports(src_stmt).exports.is_empty());

        let src_call_init = r#"
const booted = registerHooks();
export const pureArrow = (c) => c.text("ok");
"#;
        assert!(extract_module_handler_exports(src_call_init).exports.is_empty());
    }

    #[test]
    fn extracts_official_mw_factories_and_rejects_private_const_refs() {
        let src = r#"
import { cors as myCors } from "hono/cors";
import { poweredBy } from "hono/powered-by";
import { bearerAuth } from "hono/bearer-auth";
import { every, except } from "hono/combine";

const SECRET = "private-token";
let DYNAMIC_SECRET = "mutable";
export const apiCors = myCors({ origin: "https://app.example.com" });
const isHealth = (c) => c.req.path === "/health";
export const apiAuth = bearerAuth({ token: "literal-ok" });
export const foldedAuth = bearerAuth({ token: SECRET });
export const unsafeAuth = bearerAuth({ token: DYNAMIC_SECRET });
export const pipeline = every(apiCors, except(isHealth, apiAuth));
export default poweredBy({ serverName: "Pyris" });
"#;
        let out = extract_module_handler_exports(src);
        assert!(out.exports.contains_key("apiCors"));
        assert!(out.exports.contains_key("apiAuth"));
        assert!(out.exports.contains_key("foldedAuth"));
        assert!(out.exports.contains_key("pipeline"));
        assert!(out.exports.contains_key("default"));
        assert!(!out.exports.contains_key("unsafeAuth"));
        match out.exports.get("foldedAuth") {
            Some(ExportedBinding::OfficialMw(js, _)) => {
                assert!(js.contains("\"private-token\""));
                assert!(!js.contains("SECRET"));
            }
            other => panic!("expected OfficialMw for foldedAuth, got {other:?}"),
        }
        match out.exports.get("pipeline") {
            Some(ExportedBinding::OfficialMw(js, imps)) => {
                assert!(js.contains("__pyris_ext_every("));
                assert!(js.contains("__pyris_ext_cors("));
                assert!(js.contains("__pyris_ext_except("));
                assert!(js.contains("__pyris_ext_bearerAuth("));
                assert!(imps.iter().any(|(p, n)| p == "hono/cors" && n == "cors"));
                assert!(imps.iter().any(|(p, n)| p == "hono/combine" && n == "every"));
            }
            other => panic!("expected OfficialMw for pipeline, got {other:?}"),
        }
    }

    #[test]
    fn extracts_cross_file_const_values_and_rejects_mutated_or_side_effectful() {
        let src = r#"
const KB = 1024;
export const MAX_BODY = 2 * KB;
export const API_TOKEN = "secret-c93";
export const TPL_REALM = `api-realm-c96`;
const LOCAL_ORIGINS = ["https://app.example.com", "https://admin.example.com"];
export { LOCAL_ORIGINS as ALLOWED_ORIGINS };
export let MUTABLE = "nope";
export const MUTATED_ARR = ["a"];
export default "Pyris-Realm";
"#;
        let out = extract_module_handler_exports(src);
        assert_eq!(
            out.exports.get("MAX_BODY"),
            Some(&ExportedBinding::Const(ExternalConstValue::U64(2048)))
        );
        assert_eq!(
            out.exports.get("API_TOKEN"),
            Some(&ExportedBinding::Const(ExternalConstValue::Str(
                "secret-c93".to_string()
            )))
        );
        assert_eq!(
            out.exports.get("TPL_REALM"),
            Some(&ExportedBinding::Const(ExternalConstValue::Str(
                "api-realm-c96".to_string()
            )))
        );
        assert_eq!(
            out.exports.get("ALLOWED_ORIGINS"),
            Some(&ExportedBinding::Const(ExternalConstValue::StrArray(vec![
                "https://app.example.com".to_string(),
                "https://admin.example.com".to_string(),
            ])))
        );
        assert_eq!(
            out.exports.get("default"),
            Some(&ExportedBinding::Const(ExternalConstValue::Str(
                "Pyris-Realm".to_string()
            )))
        );
        assert!(!out.exports.contains_key("MUTABLE"));

        let mutated_src = r#"
export const MUTATED = ["a"];
const _ = MUTATED.push("b");
"#;
        assert!(extract_module_handler_exports(mutated_src).exports.is_empty());

        let side_effect_src = r#"
console.log("boot");
export const TOKEN = "secret";
"#;
        assert!(extract_module_handler_exports(side_effect_src).exports.is_empty());
    }
}
