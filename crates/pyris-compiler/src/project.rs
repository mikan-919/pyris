//! Multi-file project loader and cross-file `app.route()` static resolver.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    ArrayPatternElement, BindingPattern, ImportDeclarationSpecifier, ModuleExportName, Statement,
};
use oxc_parser::Parser;
use oxc_span::SourceType;

use crate::analyzer::{analyze_source_with_external, analyze_source_with_options, transpile_to_js};
use crate::diagnostics::Diagnostic;
use crate::handler_helpers::collect_imported_handler_bindings;
use crate::ir::{
    AppIR, HandlerExpr, ImportedJsxModule, ImportedName, MiddlewareEntry, ModuleScope, RouteEntry,
};
use crate::path::{join_paths, parse_path};

pub struct ProjectAnalyzeResult {
    pub app: AppIR,
    pub diagnostics: Vec<Diagnostic>,
    /// Canonical paths of all resolved cross-file dependencies (sub-apps & JSX/barrel modules).
    pub dependencies: Vec<PathBuf>,
}

struct ProjectResolver {
    module_counter: usize,
    visiting: Vec<PathBuf>,
    diagnostics: Vec<Diagnostic>,
    dependencies: HashSet<PathBuf>,
}

impl ProjectResolver {
    fn new() -> Self {
        Self {
            module_counter: 0,
            visiting: Vec::new(),
            diagnostics: Vec::new(),
            dependencies: HashSet::new(),
        }
    }

    fn load_and_flatten(
        &mut self,
        file_path: &Path,
        handler_prefix: &str,
        target_export: Option<&ImportedName>,
    ) -> Result<AppIR, Vec<Diagnostic>> {
        let canonical = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
        if self.visiting.contains(&canonical) {
            return Err(vec![Diagnostic::error(
                "E003",
                format!(
                    "Circular sub-app `route()` import detected at `{}`",
                    file_path.display()
                ),
                None,
            )]);
        }
        if target_export.is_some() {
            self.dependencies.insert(canonical.clone());
        }
        self.visiting.push(canonical);

        let source = fs::read_to_string(file_path).map_err(|e| {
            vec![Diagnostic::error(
                "E004",
                format!("Failed to read `{}`: {e}", file_path.display()),
                None,
            )]
        })?;

        let filename = file_path.to_string_lossy().to_string();
        let base_dir = file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        // Resolve self-contained relative-imported Hono factories/middlewares/handlers
        // before analyzing this module so they fuse directly to Zero-Context AOT.
        let (external_bindings, handler_deps) =
            collect_imported_handler_bindings(base_dir, &source, &filename);
        self.dependencies.extend(handler_deps);

        let analyzed = analyze_source_with_external(
            &source,
            &filename,
            handler_prefix,
            target_export,
            &external_bindings,
        )?;
        self.diagnostics.extend(analyzed.diagnostics);

        let mut app = analyzed.app;

        // Round 12 + Round 15: Load relative `.tsx`/`.jsx` component modules referenced by
        // this file's own passthrough imports BEFORE merging rewritten sub-app imports.
        let (jsx_mods, jsx_deps) = collect_imported_jsx_modules(base_dir, &app.passthrough_imports);
        app.imported_jsx_modules.extend(jsx_mods);
        self.dependencies.extend(jsx_deps);
        collect_relative_passthrough_deps(base_dir, &app.passthrough_imports, &mut self.dependencies);

        let pending = std::mem::take(&mut app.pending_route_imports);

        if !pending.is_empty() {

            // Track items with composite (major_order, minor_order) so sub-app routes/middlewares
            // are inserted at the exact `app.route()` registration point.
            let mut ordered_mws: Vec<(usize, usize, MiddlewareEntry)> = app
                .middlewares
                .drain(..)
                .map(|m| (m.order, 0, m))
                .collect();
            let mut ordered_routes: Vec<(usize, usize, RouteEntry)> = app
                .routes
                .drain(..)
                .map(|r| (r.order, 0, r))
                .collect();

            for req in pending {
                let Some(resolved_path) = resolve_module_path(base_dir, &req.import_source) else {
                    self.diagnostics.push(Diagnostic::error(
                        "E004",
                        format!(
                            "Could not resolve sub-app import `{}` from `{}`",
                            req.import_source,
                            file_path.display()
                        ),
                        None,
                    ));
                    continue;
                };

                let (actual_path, actual_imported_name) =
                    match self.resolve_barrel_reexport(&resolved_path, &req.imported_name) {
                        Ok(pair) => pair,
                        Err(diags) => {
                            self.diagnostics.extend(diags);
                            continue;
                        }
                    };

                self.module_counter += 1;
                let mod_id = self.module_counter;
                let sub_prefix = format!("__m{mod_id}_");

                let mut sub_app = self.load_and_flatten(
                    &actual_path,
                    &sub_prefix,
                    Some(&actual_imported_name),
                )?;

                // Merge passthrough imports from sub-app (rewriting relative specifiers from
                // the sub-app's directory to this parent file's directory, then deduplicating).
                let sub_base_dir = actual_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                for imp in sub_app.passthrough_imports.drain(..) {
                    let rewritten = rewrite_relative_import_specifier(&imp, sub_base_dir, base_dir);
                    if !app.passthrough_imports.contains(&rewritten) {
                        app.passthrough_imports.push(rewritten);
                    }
                }

                // Merge any nested module scopes & imported JSX modules created by the sub-app
                app.module_scopes.extend(sub_app.module_scopes.drain(..));
                app.imported_jsx_modules
                    .extend(sub_app.imported_jsx_modules.drain(..));
                for k in sub_app.ambiguous_external_consts.drain() {
                    app.external_consts.remove(&k);
                    app.ambiguous_external_consts.insert(k);
                }
                for (k, v) in sub_app.external_consts.drain() {
                    if app.ambiguous_external_consts.contains(&k) {
                        continue;
                    }
                    if let Some(prev) = app.external_consts.get(&k) {
                        if prev != &v {
                            app.external_consts.remove(&k);
                            app.ambiguous_external_consts.insert(k);
                        }
                    } else {
                        app.external_consts.insert(k, v);
                    }
                }

                // If the sub-app has local top-level statements (helpers/constants), wrap ONLY
                // the handlers/middlewares that actually reference a local binding from those
                // statements in a lexically isolated IIFE ModuleScope. Handlers that do not
                // touch any sub-app local binding stay eligible for Zero-Context inlining and
                // AOT middleware fusion.
                let wrap_in_scope = !sub_app.passthrough_stmts.is_empty();
                let mut scope_handlers: Vec<HandlerExpr> = Vec::new();
                let mut seen_ids: HashSet<String> = HashSet::new();

                if wrap_in_scope {
                    let local_bindings = collect_top_level_bindings(&sub_app.passthrough_stmts);
                    for mw in &mut sub_app.middlewares {
                        for h in &mut mw.handlers {
                            let needs_scope = match &local_bindings {
                                Some(bindings) => references_any_ident(&h.js_code, bindings),
                                None => true,
                            };
                            if needs_scope && !h.from_module_scope && seen_ids.insert(h.id.clone()) {
                                scope_handlers.push(h.clone());
                                h.from_module_scope = true;
                            }
                        }
                    }
                    for r in &mut sub_app.routes {
                        for h in &mut r.handlers {
                            let needs_scope = match &local_bindings {
                                Some(bindings) => references_any_ident(&h.js_code, bindings),
                                None => true,
                            };
                            if needs_scope && !h.from_module_scope && seen_ids.insert(h.id.clone()) {
                                scope_handlers.push(h.clone());
                                h.from_module_scope = true;
                            }
                        }
                    }
                    if let Some(oe) = &mut sub_app.on_error {
                        let needs_scope = match &local_bindings {
                            Some(bindings) => references_any_ident(&oe.js_code, bindings),
                            None => true,
                        };
                        if needs_scope && !oe.from_module_scope && seen_ids.insert(oe.id.clone()) {
                            scope_handlers.push(oe.clone());
                            oe.from_module_scope = true;
                        }
                    }
                    for se in &mut sub_app.sub_on_errors {
                        let needs_scope = match &local_bindings {
                            Some(bindings) => references_any_ident(&se.js_code, bindings),
                            None => true,
                        };
                        if needs_scope && !se.from_module_scope && seen_ids.insert(se.id.clone()) {
                            scope_handlers.push(se.clone());
                            se.from_module_scope = true;
                        }
                    }

                    app.module_scopes.push(ModuleScope {
                        label: actual_path
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| format!("module_{mod_id}")),
                        stmts: sub_app.passthrough_stmts,
                        handlers: scope_handlers,
                    });
                }

                // Preserve sub-router specific `subApp.onError(...)` boundaries (and any nested
                // sub-router error handlers inside `sub_app`) by wrapping every middleware/route
                // handler registered on `sub_app` with `__pyris_wrap_err(..., oe_id)`.
                for se in sub_app.sub_on_errors.drain(..) {
                    if !app.sub_on_errors.iter().any(|e| e.id == se.id) {
                        app.sub_on_errors.push(se);
                    }
                }
                if let Some(sub_oe) = sub_app.on_error.take() {
                    let oe_id = sub_oe.id.clone();
                    if !app.sub_on_errors.iter().any(|e| e.id == oe_id) {
                        app.sub_on_errors.push(sub_oe);
                    }
                    let mut wrap_counter = 0usize;
                    for mw in &mut sub_app.middlewares {
                        let mut wrapped = Vec::with_capacity(mw.handlers.len());
                        for h in mw.handlers.drain(..) {
                            let target_expr = if h.from_module_scope {
                                h.id
                            } else {
                                format!("({})", h.js_code)
                            };
                            wrapped.push(HandlerExpr {
                                id: format!("{sub_prefix}__we_{wrap_counter}"),
                                js_code: format!("__pyris_wrap_err({target_expr}, {oe_id})"),
                                from_module_scope: false,
                                form2: None,
                            });
                            wrap_counter += 1;
                        }
                        mw.handlers = wrapped;
                    }
                    for r in &mut sub_app.routes {
                        let mut wrapped = Vec::with_capacity(r.handlers.len());
                        for h in r.handlers.drain(..) {
                            let target_expr = if h.from_module_scope {
                                h.id
                            } else {
                                format!("({})", h.js_code)
                            };
                            wrapped.push(HandlerExpr {
                                id: format!("{sub_prefix}__we_{wrap_counter}"),
                                js_code: format!("__pyris_wrap_err({target_expr}, {oe_id})"),
                                from_module_scope: false,
                                form2: None,
                            });
                            wrap_counter += 1;
                        }
                        r.handlers = wrapped;
                    }
                }

                // Prefix and insert sub-app middlewares & routes at `req.order`
                for mw in sub_app.middlewares {
                    let joined = join_paths(&req.prefix, &mw.path.raw);
                    let merged_bp = if mw.base_path == "/" {
                        if req.prefix.is_empty() { "/".to_string() } else { req.prefix.clone() }
                    } else {
                        join_paths(&req.prefix, &mw.base_path)
                    };
                    match parse_path(&joined) {
                        Ok(parsed) => {
                            let minor = mw.order;
                            ordered_mws.push((
                                req.order,
                                minor,
                                MiddlewareEntry {
                                    order: 0,
                                    path: parsed,
                                    base_path: merged_bp,
                                    except_paths: mw.except_paths,
                                    handlers: mw.handlers,
                                },
                            ));
                        }
                        Err(err) => {
                            self.diagnostics.push(Diagnostic::error("E001", err, None));
                        }
                    }
                }

                for r in sub_app.routes {
                    let joined = join_paths(&req.prefix, &r.path.raw);
                    let merged_bp = if r.base_path == "/" {
                        if req.prefix.is_empty() { "/".to_string() } else { req.prefix.clone() }
                    } else {
                        join_paths(&req.prefix, &r.base_path)
                    };
                    match parse_path(&joined) {
                        Ok(parsed) => {
                            let minor = r.order;
                            ordered_routes.push((
                                req.order,
                                minor,
                                RouteEntry {
                                    order: 0,
                                    method: r.method,
                                    path: parsed,
                                    base_path: merged_bp,
                                    handlers: r.handlers,
                                },
                            ));
                        }
                        Err(err) => {
                            self.diagnostics.push(Diagnostic::error("E001", err, None));
                        }
                    }
                }
            }

            // Re-assign dense monotonic `order` preserving exact registration order across
            // both middlewares and routes together.
            enum Item {
                Mw(MiddlewareEntry),
                Route(RouteEntry),
            }
            let mut combined: Vec<(usize, usize, Item)> = Vec::new();
            for (maj, min, m) in ordered_mws {
                combined.push((maj, min, Item::Mw(m)));
            }
            for (maj, min, r) in ordered_routes {
                combined.push((maj, min, Item::Route(r)));
            }
            combined.sort_by_key(|(maj, min, _)| (*maj, *min));

            for (idx, (_, _, item)) in combined.into_iter().enumerate() {
                match item {
                    Item::Mw(mut m) => {
                        m.order = idx;
                        app.middlewares.push(m);
                    }
                    Item::Route(mut r) => {
                        r.order = idx;
                        app.routes.push(r);
                    }
                }
            }
        }

        self.visiting.pop();
        Ok(app)
    }

    /// Follow relative barrel re-exports (`export { a as b } from "./sub"`, `export { default as b } from "./sub"`,
    /// `export * from "./sub"`, `export * as ns` skipped, or `import x from "./sub"; export { x as b }`)
    /// until reaching the concrete file that defines the target Hono sub-app export, while recording
    /// every traversed barrel file in `self.dependencies` for `pyris dev` hot-reload watching.
    fn resolve_barrel_reexport(
        &mut self,
        start_path: &Path,
        wanted: &ImportedName,
    ) -> Result<(PathBuf, ImportedName), Vec<Diagnostic>> {
        let mut visited = HashSet::<PathBuf>::new();
        self.resolve_barrel_step(start_path, wanted, &mut visited)
    }

    fn resolve_barrel_step(
        &mut self,
        file_path: &Path,
        wanted: &ImportedName,
        visited: &mut HashSet<PathBuf>,
    ) -> Result<(PathBuf, ImportedName), Vec<Diagnostic>> {
        let canonical = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
        if !visited.insert(canonical.clone()) {
            return Err(vec![Diagnostic::error(
                "E003",
                format!(
                    "Circular barrel re-export detected at `{}`",
                    file_path.display()
                ),
                None,
            )]);
        }

        let Ok(source) = fs::read_to_string(file_path) else {
            return Ok((file_path.to_path_buf(), wanted.clone()));
        };
        let base_dir = file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let source_type = SourceType::from_path(file_path).unwrap_or_else(|_| SourceType::tsx());
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, &source, source_type).parse();
        if !parsed.diagnostics.is_empty() {
            return Ok((file_path.to_path_buf(), wanted.clone()));
        }

        let wanted_key = match wanted {
            ImportedName::Default => "default",
            ImportedName::Named(n) => n.as_str(),
        };

        // Track relative imports in this module in case it does `import sub from "./sub"; export { sub as alias };`
        // or `import { sub } from "./sub"; export default sub;`
        let mut rel_imports: Vec<(String, String, ImportedName)> = Vec::new();
        let mut direct_export_from: Option<(String, ImportedName)> = None;
        let mut local_reexport_ident: Option<String> = None;
        let mut star_sources: Vec<String> = Vec::new();

        for stmt in &parsed.program.body {
            match stmt {
                Statement::ImportDeclaration(decl) => {
                    let Some(src) = decl.source.value.as_str() else {
                        continue;
                    };
                    if !src.starts_with("./") && !src.starts_with("../") {
                        continue;
                    }
                    if let Some(specs) = &decl.specifiers {
                        for spec in specs {
                            match spec {
                                ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                                    rel_imports.push((
                                        def.local.name.to_string(),
                                        src.to_string(),
                                        ImportedName::Default,
                                    ));
                                }
                                ImportDeclarationSpecifier::ImportSpecifier(named) => {
                                    let imp_str = module_export_name_str(&named.imported);
                                    let target = if imp_str == "default" {
                                        ImportedName::Default
                                    } else {
                                        ImportedName::Named(imp_str.to_string())
                                    };
                                    rel_imports.push((
                                        named.local.name.to_string(),
                                        src.to_string(),
                                        target,
                                    ));
                                }
                                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => {}
                            }
                        }
                    }
                }
                Statement::ExportFromDeclaration(ef) => {
                    let Some(src) = ef.source.value.as_str() else {
                        continue;
                    };
                    if !src.starts_with("./") && !src.starts_with("../") {
                        continue;
                    }
                    for spec in &ef.specifiers {
                        let exported = module_export_name_str(&spec.exported);
                        if exported == wanted_key {
                            let local = module_export_name_str(&spec.local);
                            let next_wanted = if local == "default" {
                                ImportedName::Default
                            } else {
                                ImportedName::Named(local.to_string())
                            };
                            direct_export_from = Some((src.to_string(), next_wanted));
                            break;
                        }
                    }
                }
                Statement::ExportAllDeclaration(ea) => {
                    if ea.exported.is_some() {
                        // `export * as ns from "./sub"` exports a namespace object, not a Hono app directly.
                        continue;
                    }
                    if wanted_key != "default"
                        && let Some(src) = ea.source.value.as_str()
                        && (src.starts_with("./") || src.starts_with("../"))
                    {
                        star_sources.push(src.to_string());
                    }
                }
                Statement::ExportNamedDeclaration(en) => {
                    for spec in &en.specifiers {
                        let exported = module_export_name_str(&spec.exported);
                        if exported == wanted_key {
                            local_reexport_ident =
                                Some(module_export_name_str(&spec.local).to_string());
                        }
                    }
                }
                Statement::ExportDefaultDeclaration(ed) if wanted_key == "default" => {
                    if let oxc_ast::ast::ExportDefaultDeclarationKind::Identifier(id) =
                        &ed.declaration
                    {
                        local_reexport_ident = Some(id.name.to_string());
                    }
                }
                _ => {}
            }
        }

        // 1. Explicit `export { x as wanted } from "./child"`
        if let Some((child_spec, next_wanted)) = direct_export_from
            && let Some(child_path) = resolve_module_path(base_dir, &child_spec)
        {
            self.dependencies.insert(canonical);
            return self.resolve_barrel_step(&child_path, &next_wanted, visited);
        }

        // 2. Imported binding re-exported via `export { x as wanted }` or `export default x`
        if let Some(local_id) = &local_reexport_ident
            && let Some((_, child_spec, next_wanted)) =
                rel_imports.iter().find(|(loc, _, _)| loc == local_id)
            && let Some(child_path) = resolve_module_path(base_dir, child_spec)
        {
            self.dependencies.insert(canonical);
            return self.resolve_barrel_step(&child_path, next_wanted, visited);
        }

        // 3. `export * from "./child"` — probe children if this file itself doesn't define `wanted`.
        if !star_sources.is_empty() {
            let filename = file_path.to_string_lossy().to_string();
            if analyze_source_with_options(&source, &filename, "", Some(wanted)).is_ok() {
                return Ok((file_path.to_path_buf(), wanted.clone()));
            }
            for child_spec in &star_sources {
                let Some(child_path) = resolve_module_path(base_dir, child_spec) else {
                    continue;
                };
                let mut probe_visited = visited.clone();
                if let Ok((found_path, found_wanted)) =
                    self.resolve_barrel_step(&child_path, wanted, &mut probe_visited)
                    && let Ok(found_src) = fs::read_to_string(&found_path)
                {
                    let found_name = found_path.to_string_lossy().to_string();
                    if analyze_source_with_options(
                        &found_src,
                        &found_name,
                        "",
                        Some(&found_wanted),
                    )
                    .is_ok()
                    {
                        self.dependencies.insert(canonical);
                        visited.extend(probe_visited);
                        return Ok((found_path, found_wanted));
                    }
                }
            }
        }

        Ok((file_path.to_path_buf(), wanted.clone()))
    }
}

pub(crate) fn module_export_name_str<'a>(name: &'a ModuleExportName<'a>) -> &'a str {
    match name {
        ModuleExportName::IdentifierName(id) => id.name.as_str(),
        ModuleExportName::IdentifierReference(id) => id.name.as_str(),
        ModuleExportName::StringLiteral(s) => s.value.as_str().unwrap_or(""),
    }
}

/// Rewrite a relative ESM import specifier (`./...` or `../...`) inside a single import statement
/// so that it resolves to the same target when emitted from `to_dir` instead of `from_dir`.
pub(crate) fn rewrite_relative_import_specifier(
    import_stmt: &str,
    from_dir: &Path,
    to_dir: &Path,
) -> String {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, import_stmt, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return import_stmt.to_string();
    }
    let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return import_stmt.to_string();
    };
    let Some(src) = decl.source.value.as_str() else {
        return import_stmt.to_string();
    };
    if !src.starts_with("./") && !src.starts_with("../") {
        return import_stmt.to_string();
    }

    let from_norm = normalize_dir_for_rel(from_dir, to_dir);
    let to_norm = normalize_dir_for_rel(to_dir, from_dir);

    let mut target = normalize_lexical_path(&from_norm.join(src));
    // Resolve extensionless relative imports (e.g. `../lib/format` -> `../src/lib/format.ts`)
    // when a concrete file exists on disk so Node.js / Deno ESM can load the compiled bundle directly.
    if !target.is_file() {
        if let Some(resolved) = resolve_existing_module_file(&target) {
            target = resolved;
        } else if from_norm == to_norm {
            return import_stmt.to_string();
        }
    } else if from_norm == to_norm {
        return import_stmt.to_string();
    }

    let Some(rel) = relative_path_between(&to_norm, &target) else {
        return import_stmt.to_string();
    };
    let mut new_spec = rel.to_string_lossy().replace('\\', "/");
    if !new_spec.starts_with("./") && !new_spec.starts_with("../") {
        new_spec = format!("./{new_spec}");
    }
    if new_spec == src {
        return import_stmt.to_string();
    }

    let sp = decl.source.span;
    let mut out = String::with_capacity(import_stmt.len() + new_spec.len());
    out.push_str(&import_stmt[..sp.start as usize]);
    out.push_str(&format!("{new_spec:?}"));
    out.push_str(&import_stmt[sp.end as usize..]);
    out
}

fn resolve_existing_module_file(base: &Path) -> Option<PathBuf> {
    const EXTS: &[&str] = &["ts", "tsx", "mts", "js", "jsx", "mjs", "cjs"];
    if base.extension().is_none() {
        for ext in EXTS {
            let mut candidate = base.as_os_str().to_os_string();
            candidate.push(".");
            candidate.push(ext);
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Some(p);
            }
        }
        for ext in EXTS {
            let p = base.join(format!("index.{ext}"));
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn normalize_dir_for_rel(dir: &Path, other: &Path) -> PathBuf {
    let d = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let o = if other.as_os_str().is_empty() {
        Path::new(".")
    } else {
        other
    };
    if d.is_absolute() != o.is_absolute() {
        if !d.is_absolute() {
            if let Ok(cwd) = std::env::current_dir() {
                return normalize_lexical_path(&cwd.join(d));
            }
        }
    }
    normalize_lexical_path(d)
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => out.push(comp.as_os_str()),
            },
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn relative_path_between(from_dir: &Path, target: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let from_comps: Vec<Component<'_>> = from_dir
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();
    let target_comps: Vec<Component<'_>> = target
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();

    let mut common = 0usize;
    while common < from_comps.len()
        && common < target_comps.len()
        && from_comps[common] == target_comps[common]
    {
        common += 1;
    }

    // Cannot compute relative path across different prefixes/roots
    if from_comps[common..]
        .iter()
        .any(|c| matches!(c, Component::RootDir | Component::Prefix(_) | Component::ParentDir))
    {
        return None;
    }

    let mut rel = PathBuf::new();
    for _ in &from_comps[common..] {
        rel.push("..");
    }
    for c in &target_comps[common..] {
        rel.push(c.as_os_str());
    }
    if rel.as_os_str().is_empty() {
        Some(PathBuf::from("."))
    } else {
        Some(rel)
    }
}

/// Inspect relative passthrough imports (`./...`, `../...`) for PascalCase component bindings,
/// resolve matching `.tsx`/`.jsx` files (including transitive imports and barrel re-exports),
/// and transpile them to ESM JS in post-order (dependencies before dependents) for AOT inlining.
fn collect_imported_jsx_modules(
    base_dir: &Path,
    passthrough_imports: &[String],
) -> (Vec<ImportedJsxModule>, HashSet<PathBuf>) {
    let mut out = Vec::new();
    let mut visited = HashSet::<PathBuf>::new();
    for imp in passthrough_imports {
        let Some((src, bindings)) = parse_relative_component_import(imp) else {
            continue;
        };
        load_jsx_module_recursive(base_dir, &src, bindings, true, &mut visited, &mut out);
    }
    (out, visited)
}

/// Record resolved canonical paths of all relative (`./...` / `../...`) passthrough modules
/// and their transitive relative imports/re-exports so `pyris dev` and Vite/Bun plugins
/// watch non-JSX TypeScript/JavaScript helper modules as well.
fn collect_relative_passthrough_deps(
    base_dir: &Path,
    passthrough_imports: &[String],
    visited: &mut HashSet<PathBuf>,
) {
    for imp in passthrough_imports {
        if let Some(spec) = extract_relative_import_specifier(imp) {
            visit_relative_dep_recursive(base_dir, &spec, visited);
        }
    }
}

fn extract_relative_import_specifier(imp: &str) -> Option<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, imp, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return None;
    };
    let src = decl.source.value.as_str()?;
    if src.starts_with("./") || src.starts_with("../") {
        Some(src.to_string())
    } else {
        None
    }
}

fn visit_relative_dep_recursive(base_dir: &Path, specifier: &str, visited: &mut HashSet<PathBuf>) {
    let Some(resolved) = resolve_module_path(base_dir, specifier) else {
        return;
    };
    let canonical = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
    if !visited.insert(canonical) {
        return;
    }
    let Ok(source) = fs::read_to_string(&resolved) else {
        return;
    };
    let child_dir = resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let source_type = SourceType::from_path(&resolved).unwrap_or_else(|_| SourceType::tsx());
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &source, source_type).parse();
    let mut child_specs: Vec<String> = Vec::new();
    for stmt in &parsed.program.body {
        let src_opt = match stmt {
            Statement::ImportDeclaration(decl) => decl.source.value.as_str(),
            Statement::ExportFromDeclaration(ef) => ef.source.value.as_str(),
            Statement::ExportAllDeclaration(decl) => decl.source.value.as_str(),
            _ => None,
        };
        if let Some(s) = src_opt {
            if s.starts_with("./") || s.starts_with("../") {
                child_specs.push(s.to_string());
            }
        }
    }
    for child in child_specs {
        visit_relative_dep_recursive(child_dir, &child, visited);
    }
}

fn parse_relative_component_import(imp: &str) -> Option<(String, Vec<(String, String)>)> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, imp, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return None;
    };
    let src = decl.source.value.as_str()?;
    if !src.starts_with("./") && !src.starts_with("../") {
        return None;
    }
    let specs = decl.specifiers.as_ref()?;
    let mut bindings: Vec<(String, String)> = Vec::new();
    for spec in specs {
        match spec {
            ImportDeclarationSpecifier::ImportSpecifier(named) => {
                let imported = module_export_name_str(&named.imported);
                let local = named.local.name.as_str();
                if local.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    bindings.push((imported.to_string(), local.to_string()));
                }
            }
            ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                let local = def.local.name.as_str();
                if local.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    bindings.push(("default".to_string(), local.to_string()));
                }
            }
            ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => {}
        }
    }
    if bindings.is_empty() {
        None
    } else {
        Some((src.to_string(), bindings))
    }
}

/// Extract child relative component imports & barrel re-exports from a transpiled JS module.
fn extract_child_component_refs(js_source: &str) -> Vec<(String, Vec<(String, String)>)> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, js_source, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return Vec::new();
    }
    let mut refs = Vec::new();
    for stmt in &parsed.program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                let Some(src) = decl.source.value.as_str() else {
                    continue;
                };
                if !src.starts_with("./") && !src.starts_with("../") {
                    continue;
                }
                let Some(specs) = &decl.specifiers else {
                    continue;
                };
                let mut bindings = Vec::new();
                for spec in specs {
                    match spec {
                        ImportDeclarationSpecifier::ImportSpecifier(named) => {
                            let imported = module_export_name_str(&named.imported);
                            let local = named.local.name.as_str();
                            if local.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                                bindings.push((imported.to_string(), local.to_string()));
                            }
                        }
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                            let local = def.local.name.as_str();
                            if local.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                                bindings.push(("default".to_string(), local.to_string()));
                            }
                        }
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => {}
                    }
                }
                if !bindings.is_empty() {
                    refs.push((src.to_string(), bindings));
                }
            }
            Statement::ExportFromDeclaration(ef) => {
                let Some(src) = ef.source.value.as_str() else {
                    continue;
                };
                if !src.starts_with("./") && !src.starts_with("../") {
                    continue;
                }
                let mut bindings = Vec::new();
                for spec in &ef.specifiers {
                    let imported = module_export_name_str(&spec.local);
                    let exported = module_export_name_str(&spec.exported);
                    if exported.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                        bindings.push((imported.to_string(), exported.to_string()));
                    }
                }
                if !bindings.is_empty() {
                    refs.push((src.to_string(), bindings));
                }
            }
            _ => {}
        }
    }
    refs
}

fn load_jsx_module_recursive(
    base_dir: &Path,
    specifier: &str,
    bindings: Vec<(String, String)>,
    is_direct_import: bool,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<ImportedJsxModule>,
) {
    let Some(resolved) = resolve_module_path(base_dir, specifier) else {
        return;
    };
    let ext = resolved
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    if !matches!(ext, "tsx" | "jsx" | "ts" | "js" | "mts" | "mjs") {
        return;
    }
    let canonical = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
    let first_visit = visited.insert(canonical);
    let Ok(file_src) = fs::read_to_string(&resolved) else {
        return;
    };
    let filename = resolved.to_string_lossy().to_string();
    let Ok(js_source) = transpile_to_js(&file_src, &filename) else {
        return;
    };

    let child_refs = extract_child_component_refs(&js_source);
    let has_jsx_or_reexports = js_source.contains("hono/jsx") || !child_refs.is_empty();
    if !has_jsx_or_reexports {
        return;
    }

    if first_visit {
        let child_base = resolved.parent().unwrap_or_else(|| Path::new("."));
        for (child_spec, child_bindings) in child_refs {
            load_jsx_module_recursive(
                child_base,
                &child_spec,
                child_bindings,
                false,
                visited,
                out,
            );
        }
    }

    out.push(ImportedJsxModule {
        import_source: specifier.to_string(),
        js_source,
        bindings,
        is_direct_import,
    });
}

/// Resolve a relative TypeScript/JavaScript import specifier against `base_dir`.
pub(crate) fn resolve_module_path(base_dir: &Path, specifier: &str) -> Option<PathBuf> {
    let raw = base_dir.join(specifier);
    if raw.is_file() {
        return Some(raw);
    }

    let extensions = ["ts", "tsx", "mts", "js", "jsx", "mjs"];
    for ext in extensions {
        let candidate = base_dir.join(format!("{specifier}.{ext}"));
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if raw.is_dir() {
        for ext in extensions {
            let candidate = raw.join(format!("index.{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Collect all top-level binding names declared in `passthrough_stmts`.
/// Returns `None` if any statement fails to parse (conservative fallback: wrap all handlers).
fn collect_top_level_bindings(stmts: &[String]) -> Option<HashSet<String>> {
    let mut bindings = HashSet::new();
    let allocator = Allocator::default();
    let source_type = SourceType::mjs();
    for stmt_src in stmts {
        let parsed = Parser::new(&allocator, stmt_src, source_type).parse();
        if !parsed.diagnostics.is_empty() {
            return None;
        }
        for stmt in &parsed.program.body {
            match stmt {
                Statement::VariableDeclaration(vd) => {
                    for decl in &vd.declarations {
                        collect_binding_pattern_names(&decl.id, &mut bindings);
                    }
                }
                Statement::FunctionDeclaration(fd) => {
                    if let Some(id) = &fd.id {
                        bindings.insert(id.name.to_string());
                    }
                }
                Statement::ClassDeclaration(cd) => {
                    if let Some(id) = &cd.id {
                        bindings.insert(id.name.to_string());
                    }
                }
                _ => {}
            }
        }
    }
    Some(bindings)
}

fn collect_binding_pattern_names(pat: &BindingPattern<'_>, out: &mut HashSet<String>) {
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            out.insert(id.name.to_string());
        }
        BindingPattern::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_binding_pattern_names(&prop.value, out);
            }
            if let Some(rest) = &obj.rest {
                collect_binding_pattern_names(&rest.argument, out);
            }
        }
        BindingPattern::ArrayPattern(arr) => {
            for elem in &arr.elements {
                match elem {
                    ArrayPatternElement::Elision(_) => {}
                    ArrayPatternElement::BindingIdentifier(id) => {
                        out.insert(id.name.to_string());
                    }
                    ArrayPatternElement::ObjectPattern(obj) => {
                        for prop in &obj.properties {
                            collect_binding_pattern_names(&prop.value, out);
                        }
                        if let Some(rest) = &obj.rest {
                            collect_binding_pattern_names(&rest.argument, out);
                        }
                    }
                    ArrayPatternElement::ArrayPattern(inner) => {
                        for sub in &inner.elements {
                            if let ArrayPatternElement::BindingIdentifier(id) = sub {
                                out.insert(id.name.to_string());
                            }
                        }
                        if let Some(rest) = &inner.rest {
                            collect_binding_pattern_names(&rest.argument, out);
                        }
                    }
                    ArrayPatternElement::AssignmentPattern(assign) => {
                        collect_binding_pattern_names(&assign.left, out);
                    }
                }
            }
            if let Some(rest) = &arr.rest {
                collect_binding_pattern_names(&rest.argument, out);
            }
        }
        BindingPattern::AssignmentPattern(assign) => {
            collect_binding_pattern_names(&assign.left, out);
        }
    }
}

/// Returns true if `js_code` contains any identifier token matching a name in `bindings`.
fn references_any_ident(js_code: &str, bindings: &HashSet<String>) -> bool {
    if bindings.is_empty() {
        return false;
    }
    let bytes = js_code.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            if bindings.contains(&js_code[start..i]) {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Analyze an entry file and statically resolve all cross-file `app.route()` imports.
pub fn analyze_project(entry_path: &Path) -> Result<ProjectAnalyzeResult, Vec<Diagnostic>> {
    let entry_canonical = fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
    let mut resolver = ProjectResolver::new();
    let app = resolver.load_and_flatten(entry_path, "", None)?;
    resolver.dependencies.remove(&entry_canonical);
    let mut dependencies: Vec<PathBuf> = resolver.dependencies.into_iter().collect();
    dependencies.sort();
    Ok(ProjectAnalyzeResult {
        app,
        diagnostics: resolver.diagnostics,
        dependencies,
    })
}
