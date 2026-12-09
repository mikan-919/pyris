//! Multi-file project loader and cross-file `app.route()` static resolver.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::analyzer::analyze_source_with_options;
use crate::diagnostics::Diagnostic;
use crate::ir::{AppIR, HandlerExpr, ImportedName, MiddlewareEntry, ModuleScope, RouteEntry};
use crate::path::{join_paths, parse_path};

pub struct ProjectAnalyzeResult {
    pub app: AppIR,
    pub diagnostics: Vec<Diagnostic>,
}

struct ProjectResolver {
    module_counter: usize,
    visiting: Vec<PathBuf>,
    diagnostics: Vec<Diagnostic>,
}

impl ProjectResolver {
    fn new() -> Self {
        Self {
            module_counter: 0,
            visiting: Vec::new(),
            diagnostics: Vec::new(),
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
        self.visiting.push(canonical);

        let source = fs::read_to_string(file_path).map_err(|e| {
            vec![Diagnostic::error(
                "E004",
                format!("Failed to read `{}`: {e}", file_path.display()),
                None,
            )]
        })?;

        let filename = file_path.to_string_lossy().to_string();
        let analyzed = analyze_source_with_options(&source, &filename, handler_prefix, target_export)?;
        self.diagnostics.extend(analyzed.diagnostics);

        let mut app = analyzed.app;
        let pending = std::mem::take(&mut app.pending_route_imports);

        if !pending.is_empty() {
            let base_dir = file_path.parent().unwrap_or_else(|| Path::new("."));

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

                self.module_counter += 1;
                let mod_id = self.module_counter;
                let sub_prefix = format!("__m{mod_id}_");

                let mut sub_app = self.load_and_flatten(
                    &resolved_path,
                    &sub_prefix,
                    Some(&req.imported_name),
                )?;

                // Merge passthrough imports from sub-app (deduplicated)
                for imp in sub_app.passthrough_imports.drain(..) {
                    if !app.passthrough_imports.contains(&imp) {
                        app.passthrough_imports.push(imp);
                    }
                }

                // Merge any nested module scopes created by the sub-app
                app.module_scopes.extend(sub_app.module_scopes.drain(..));

                // If the sub-app has local top-level statements (helpers/constants), wrap its
                // own handlers in a lexically isolated IIFE ModuleScope to prevent collisions.
                let wrap_in_scope = !sub_app.passthrough_stmts.is_empty();
                let mut scope_handlers: Vec<HandlerExpr> = Vec::new();
                let mut seen_ids: HashSet<String> = HashSet::new();

                if wrap_in_scope {
                    for mw in &mut sub_app.middlewares {
                        for h in &mut mw.handlers {
                            if !h.from_module_scope && seen_ids.insert(h.id.clone()) {
                                scope_handlers.push(h.clone());
                                h.from_module_scope = true;
                            }
                        }
                    }
                    for r in &mut sub_app.routes {
                        for h in &mut r.handlers {
                            if !h.from_module_scope && seen_ids.insert(h.id.clone()) {
                                scope_handlers.push(h.clone());
                                h.from_module_scope = true;
                            }
                        }
                    }

                    if !scope_handlers.is_empty() {
                        app.module_scopes.push(ModuleScope {
                            label: resolved_path
                                .file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_else(|| format!("module_{mod_id}")),
                            stmts: sub_app.passthrough_stmts,
                            handlers: scope_handlers,
                        });
                    }
                }

                // Prefix and insert sub-app middlewares & routes at `req.order`
                for mw in sub_app.middlewares {
                    let joined = join_paths(&req.prefix, &mw.path.raw);
                    match parse_path(&joined) {
                        Ok(parsed) => {
                            let minor = mw.order;
                            ordered_mws.push((
                                req.order,
                                minor,
                                MiddlewareEntry {
                                    order: 0,
                                    path: parsed,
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
}

/// Resolve a relative TypeScript/JavaScript import specifier against `base_dir`.
fn resolve_module_path(base_dir: &Path, specifier: &str) -> Option<PathBuf> {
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

/// Analyze an entry file and statically resolve all cross-file `app.route()` imports.
pub fn analyze_project(entry_path: &Path) -> Result<ProjectAnalyzeResult, Vec<Diagnostic>> {
    let mut resolver = ProjectResolver::new();
    let app = resolver.load_and_flatten(entry_path, "", None)?;
    Ok(ProjectAnalyzeResult {
        app,
        diagnostics: resolver.diagnostics,
    })
}
