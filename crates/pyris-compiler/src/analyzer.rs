//! Static AST analyzer for Hono-compatible TypeScript/JavaScript sources using `oxc`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, Declaration, ExportDefaultDeclarationKind,
    Expression, ImportDeclarationSpecifier, ObjectPropertyKind, PropertyKey, Statement,
};
use oxc_codegen::Codegen;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType};
use oxc_transformer::{TransformOptions, Transformer};

use crate::diagnostics::Diagnostic;
use crate::ir::{
    AppIR, ExportKind, HandlerExpr, HttpMethod, ImportedName, MiddlewareEntry, PendingRouteImport,
    RouteEntry,
};
use crate::path::{join_paths, parse_path};

/// Result of analyzing a single source file.
pub struct AnalyzeResult {
    pub app: AppIR,
    pub diagnostics: Vec<Diagnostic>,
}

/// Strip TypeScript types and JSX (if any) into clean ESM JavaScript using `oxc`.
pub(crate) fn transpile_to_js(source: &str, filename: &str) -> Result<String, Vec<Diagnostic>> {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(filename).unwrap_or_else(|_| SourceType::ts());

    let parsed = Parser::new(&allocator, source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        let diags = parsed
            .diagnostics
            .into_iter()
            .map(|e| Diagnostic::error("E000", format!("Syntax error: {e}"), None))
            .collect();
        return Err(diags);
    }

    let mut program = parsed.program;
    let semantic_ret = SemanticBuilder::new().build(&program);
    let scoping = semantic_ret.semantic.into_scoping();

    let mut transform_options = TransformOptions::default();
    if source_type.is_jsx() {
        transform_options.jsx.runtime = oxc_transformer::JsxRuntime::Automatic;
        transform_options.jsx.import_source = Some("hono/jsx".to_string());
    }
    let transform_ret = Transformer::new(&allocator, Path::new(filename), &transform_options)
        .build_with_scoping(scoping, &mut program);

    if !transform_ret.diagnostics.is_empty() {
        let diags = transform_ret
            .diagnostics
            .into_iter()
            .map(|e| Diagnostic::error("E000", format!("Transform error: {e}"), None))
            .collect();
        return Err(diags);
    }

    Ok(Codegen::new().build(&program).code)
}

#[derive(Debug, Clone)]
struct AppState {
    name: String,
    strict: bool,
    base_path: String,
    /// If this binding was created via `parent.basePath('/prefix')`, points to parent app name.
    parent: Option<String>,
    routes: Vec<RouteEntry>,
    middlewares: Vec<MiddlewareEntry>,
    pending_route_imports: Vec<PendingRouteImport>,
    not_found: Option<HandlerExpr>,
    on_error: Option<HandlerExpr>,
}

impl AppState {
    fn new(name: String, strict: bool) -> Self {
        Self {
            name,
            strict,
            base_path: String::new(),
            parent: None,
            routes: Vec::new(),
            middlewares: Vec::new(),
            pending_route_imports: Vec::new(),
            not_found: None,
            on_error: None,
        }
    }
}

#[derive(Debug, Clone)]
struct ImportRecord {
    raw_stmt: String,
}

struct Analyzer<'a> {
    source: &'a str,
    handler_prefix: String,
    hono_ctors: Vec<String>,
    apps: HashMap<String, AppState>,
    app_order: Vec<String>,
    order_counter: usize,
    handler_counter: usize,
    imports: Vec<ImportRecord>,
    /// local ident -> (import index, source path, ImportedName)
    imported_idents: HashMap<String, (usize, String, ImportedName)>,
    consumed_import_indices: HashSet<usize>,
    passthrough_stmts: Vec<String>,
    dynamic_stmts: Vec<String>,
    exported_apps: HashMap<String, String>, // export name ("default" or named) -> local app var
    exported_app: Option<(String, ExportKind)>,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Analyzer<'a> {
    fn new(source: &'a str, handler_prefix: impl Into<String>) -> Self {
        Self {
            source,
            handler_prefix: handler_prefix.into(),
            hono_ctors: Vec::new(),
            apps: HashMap::new(),
            app_order: Vec::new(),
            order_counter: 0,
            handler_counter: 0,
            imports: Vec::new(),
            imported_idents: HashMap::new(),
            consumed_import_indices: HashSet::new(),
            passthrough_stmts: Vec::new(),
            dynamic_stmts: Vec::new(),
            exported_apps: HashMap::new(),
            exported_app: None,
            diagnostics: Vec::new(),
        }
    }

    fn slice(&self, start: u32, end: u32) -> &'a str {
        &self.source[start as usize..end as usize]
    }

    fn next_order(&mut self) -> usize {
        let cur = self.order_counter;
        self.order_counter += 1;
        cur
    }

    fn alloc_handler(&mut self, expr: &Expression<'a>) -> HandlerExpr {
        let id = format!("{}__h_{}", self.handler_prefix, self.handler_counter);
        self.handler_counter += 1;
        let span = expr.span();
        HandlerExpr {
            id,
            js_code: self.slice(span.start, span.end).trim().to_string(),
            from_module_scope: false,
        }
    }

    fn is_hono_source(pkg: &str) -> bool {
        pkg == "hono" || pkg == "pyris"
    }

    fn resolve_root_app_and_prefix(&self, name: &str) -> Option<(String, String)> {
        let mut cur = name.to_string();
        let mut prefixes = Vec::new();
        let mut depth = 0;
        while let Some(state) = self.apps.get(&cur) {
            if !state.base_path.is_empty() {
                prefixes.push(state.base_path.clone());
            }
            if let Some(parent) = &state.parent {
                cur = parent.clone();
                depth += 1;
                if depth > 32 {
                    break;
                }
            } else {
                let mut combined = String::new();
                for p in prefixes.into_iter().rev() {
                    combined = join_paths(&combined, &p);
                }
                return Some((cur, combined));
            }
        }
        None
    }

    fn analyze_program(&mut self, stmts: &'a [Statement<'a>]) {
        for stmt in stmts {
            self.analyze_stmt(stmt);
        }
    }

    fn analyze_stmt(&mut self, stmt: &'a Statement<'a>) {
        match stmt {
            Statement::ImportDeclaration(import_decl) => {
                let pkg = import_decl.source.value.as_str().unwrap_or("");
                if Self::is_hono_source(pkg) {
                    let mut remaining = Vec::new();
                    if let Some(specifiers) = &import_decl.specifiers {
                        for spec in specifiers {
                            match spec {
                                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                                    if s.imported.name().as_str() == "Hono" {
                                        self.hono_ctors.push(s.local.name.to_string());
                                    } else {
                                        let sp = s.span();
                                        remaining.push(self.slice(sp.start, sp.end).to_string());
                                    }
                                }
                                other => {
                                    let sp = other.span();
                                    remaining.push(self.slice(sp.start, sp.end).to_string());
                                }
                            }
                        }
                    }
                    if !remaining.is_empty() {
                        let raw_stmt = format!(
                            "import {{ {} }} from {:?};",
                            remaining.join(", "),
                            pkg
                        );
                        self.imports.push(ImportRecord { raw_stmt });
                    }
                } else {
                    let sp = import_decl.span();
                    let raw_stmt = self.slice(sp.start, sp.end).to_string();
                    let import_idx = self.imports.len();
                    if let Some(specifiers) = &import_decl.specifiers {
                        for spec in specifiers {
                            match spec {
                                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                                    let local = d.local.name.to_string();
                                    self.imported_idents.insert(
                                        local,
                                        (import_idx, pkg.to_string(), ImportedName::Default),
                                    );
                                }
                                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                                    let local = s.local.name.to_string();
                                    let imported =
                                        ImportedName::Named(s.imported.name().to_string());
                                    self.imported_idents.insert(
                                        local,
                                        (import_idx, pkg.to_string(), imported),
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                    self.imports.push(ImportRecord { raw_stmt });
                }
            }
            Statement::VariableDeclaration(var_decl) => {
                if !self.try_handle_var_decl(var_decl, false) {
                    let sp = var_decl.span();
                    self.passthrough_stmts
                        .push(self.slice(sp.start, sp.end).to_string());
                }
            }
            Statement::ExportDeclaration(export_decl) => {
                if let Declaration::VariableDeclaration(var_decl) = &export_decl.declaration {
                    if self.try_handle_var_decl(var_decl, true) {
                        return;
                    }
                }
                let sp = export_decl.span();
                self.passthrough_stmts
                    .push(self.slice(sp.start, sp.end).to_string());
            }
            Statement::ExportNamedDeclaration(export_named) => {
                let mut all_apps = !export_named.specifiers.is_empty();
                for spec in &export_named.specifiers {
                    let local = spec.local.name().as_str();
                    if self.apps.contains_key(local) {
                        let exported = spec.exported.name().to_string();
                        self.exported_apps
                            .insert(exported.clone(), local.to_string());
                        self.exported_app =
                            Some((local.to_string(), ExportKind::Named(exported)));
                    } else {
                        all_apps = false;
                    }
                }
                if all_apps {
                    return;
                }
                let sp = export_named.span();
                self.passthrough_stmts
                    .push(self.slice(sp.start, sp.end).to_string());
            }
            Statement::ExportDefaultDeclaration(export_default) => {
                if let ExportDefaultDeclarationKind::Identifier(id) = &export_default.declaration {
                    let name = id.name.as_str();
                    if self.apps.contains_key(name) {
                        self.exported_apps
                            .insert("default".to_string(), name.to_string());
                        self.exported_app = Some((name.to_string(), ExportKind::Default));
                        return;
                    }
                }
                let sp = export_default.span();
                self.passthrough_stmts
                    .push(self.slice(sp.start, sp.end).to_string());
            }
            Statement::ExpressionStatement(expr_stmt) => {
                if !self.try_handle_call_chain(&expr_stmt.expression) {
                    let sp = expr_stmt.span();
                    let text = self.slice(sp.start, sp.end).to_string();
                    if self.references_known_app(&text) {
                        self.diagnostics.push(Diagnostic::warning(
                            "W001",
                            "Dynamic Hono registration detected; routing this statement via hybrid runtime fallback",
                            Some((sp.start, sp.end)),
                        ));
                        self.dynamic_stmts.push(text);
                    } else {
                        self.passthrough_stmts.push(text);
                    }
                }
            }
            other => {
                let sp = other.span();
                let text = self.slice(sp.start, sp.end).to_string();
                if self.references_known_app(&text) {
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        "Control-flow or dynamic Hono registration detected; routing via hybrid runtime fallback",
                        Some((sp.start, sp.end)),
                    ));
                    self.dynamic_stmts.push(text);
                } else {
                    self.passthrough_stmts.push(text);
                }
            }
        }
    }

    fn try_handle_var_decl(
        &mut self,
        var_decl: &'a oxc_ast::ast::VariableDeclaration<'a>,
        is_exported: bool,
    ) -> bool {
        if var_decl.declarations.len() != 1 {
            return false;
        }
        let decl = &var_decl.declarations[0];
        let BindingPattern::BindingIdentifier(ident) = &decl.id else {
            return false;
        };
        let Some(init) = &decl.init else {
            return false;
        };

        let var_name = ident.name.to_string();

        // Case 1: `const app = new Hono({ strict: false })`
        if let Expression::NewExpression(new_expr) = init {
            if let Expression::Identifier(callee_id) = &new_expr.callee {
                let ctor = callee_id.name.as_str();
                if self.hono_ctors.iter().any(|c| c == ctor) || ctor == "Hono" {
                    let strict = extract_strict_option(&new_expr.arguments).unwrap_or(true);
                    self.apps
                        .insert(var_name.clone(), AppState::new(var_name.clone(), strict));
                    self.app_order.push(var_name.clone());
                    if is_exported {
                        self.exported_apps
                            .insert(var_name.clone(), var_name.clone());
                        self.exported_app = Some((var_name.clone(), ExportKind::Named(var_name)));
                    }
                    return true;
                }
            }
        }

        // Case 2: `const api = app.basePath('/api')`, `const routes = app.get(...)`,
        // or `const app = new Hono().get(...).post(...)` (Hono RPC chaining idiom)
        if let Expression::CallExpression(call) = init {
            if let Some((new_expr, steps)) = unwind_call_chain_from_new(call) {
                if let Expression::Identifier(callee_id) = &new_expr.callee {
                    let ctor = callee_id.name.as_str();
                    if self.hono_ctors.iter().any(|c| c == ctor) || ctor == "Hono" {
                        let strict = extract_strict_option(&new_expr.arguments).unwrap_or(true);
                        self.apps
                            .insert(var_name.clone(), AppState::new(var_name.clone(), strict));
                        self.app_order.push(var_name.clone());
                        let mut prefix = String::new();
                        for step in steps {
                            if step.method == "basePath" {
                                if let Some(p) = extract_string_arg(step.call.arguments.first()) {
                                    prefix = join_paths(&prefix, &p);
                                } else {
                                    self.diagnostics.push(Diagnostic::warning(
                                        "W001",
                                        "Dynamic argument in `basePath()` cannot be statically resolved",
                                        Some((step.call.span.start, step.call.span.end)),
                                    ));
                                }
                            } else {
                                self.apply_app_method(&var_name, &prefix, step.method, step.call);
                            }
                        }
                        if is_exported {
                            self.exported_apps
                                .insert(var_name.clone(), var_name.clone());
                            self.exported_app =
                                Some((var_name.clone(), ExportKind::Named(var_name)));
                        }
                        return true;
                    }
                }
            }

            if let Some((root_name, steps)) = unwind_call_chain(call) {
                if let Some((root_app, existing_prefix)) =
                    self.resolve_root_app_and_prefix(&root_name)
                {
                    let mut prefix = existing_prefix;
                    let mut all_handled = true;
                    for step in steps {
                        if step.method == "basePath" {
                            if let Some(p) = extract_string_arg(step.call.arguments.first()) {
                                prefix = join_paths(&prefix, &p);
                            } else {
                                self.diagnostics.push(Diagnostic::warning(
                                    "W001",
                                    "Dynamic argument in `basePath()` cannot be statically resolved",
                                    Some((step.call.span.start, step.call.span.end)),
                                ));
                                all_handled = false;
                            }
                        } else {
                            self.apply_app_method(&root_app, &prefix, step.method, step.call);
                        }
                    }
                    if all_handled {
                        let strict = self.apps.get(&root_app).map(|a| a.strict).unwrap_or(true);
                        let mut alias = AppState::new(var_name.clone(), strict);
                        alias.base_path = prefix;
                        alias.parent = Some(root_app);
                        self.apps.insert(var_name.clone(), alias);
                        if is_exported {
                            self.exported_apps
                                .insert(var_name.clone(), var_name.clone());
                            self.exported_app =
                                Some((var_name.clone(), ExportKind::Named(var_name)));
                        }
                        return true;
                    }
                }
            }
        }

        false
    }

    fn try_handle_call_chain(&mut self, expr: &'a Expression<'a>) -> bool {
        let Expression::CallExpression(call) = expr else {
            return false;
        };
        let Some((root_name, steps)) = unwind_call_chain(call) else {
            return false;
        };
        let Some((root_app, mut prefix)) = self.resolve_root_app_and_prefix(&root_name) else {
            return false;
        };

        for step in steps {
            if step.method == "basePath" {
                if let Some(p) = extract_string_arg(step.call.arguments.first()) {
                    prefix = join_paths(&prefix, &p);
                } else {
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        "Dynamic argument in `basePath()` cannot be statically resolved",
                        Some((step.call.span.start, step.call.span.end)),
                    ));
                }
            } else {
                self.apply_app_method(&root_app, &prefix, step.method, step.call);
            }
        }

        true
    }

    fn references_known_app(&self, code: &str) -> bool {
        self.apps.keys().any(|name| {
            let dot = format!("{name}.");
            code.contains(&dot)
        })
    }

    fn apply_app_method(
        &mut self,
        root_app: &str,
        prefix: &str,
        method_name: &str,
        call: &'a CallExpression<'a>,
    ) {
        let span = Some((call.span.start, call.span.end));

        // 1. Standard HTTP verb methods
        if let Some(http_method) = HttpMethod::from_method_name(method_name) {
            let Some(path_str) = extract_string_arg(call.arguments.first()) else {
                self.diagnostics.push(Diagnostic::warning(
                    "W001",
                    format!("Dynamic path in `app.{method_name}()` routed via hybrid runtime fallback"),
                    span,
                ));
                let sp = call.span();
                self.dynamic_stmts
                    .push(format!("{};", self.slice(sp.start, sp.end)));
                return;
            };
            let full_path = join_paths(prefix, &path_str);
            let parsed = match parse_path(&full_path) {
                Ok(p) => p,
                Err(err) => {
                    self.diagnostics.push(Diagnostic::error("E001", err, span));
                    return;
                }
            };
            let handlers = self.extract_handlers(&call.arguments[1..]);
            let order = self.next_order();
            if let Some(app) = self.apps.get_mut(root_app) {
                app.routes.push(RouteEntry {
                    order,
                    method: http_method,
                    path: parsed,
                    handlers,
                });
            }
            return;
        }

        match method_name {
            // 2. app.on(method, path, ...handlers)
            "on" => {
                if call.arguments.len() < 3 {
                    self.diagnostics.push(Diagnostic::error(
                        "E001",
                        "`app.on()` requires at least (method, path, handler)",
                        span,
                    ));
                    return;
                }
                let methods = extract_string_or_array(&call.arguments[0]);
                let paths = extract_string_or_array(&call.arguments[1]);
                if methods.is_empty() || paths.is_empty() {
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        "Dynamic method or path in `app.on()` cannot be statically resolved",
                        span,
                    ));
                    return;
                }
                let handlers = self.extract_handlers(&call.arguments[2..]);
                for m in &methods {
                    for p in &paths {
                        let full_path = join_paths(prefix, p);
                        match parse_path(&full_path) {
                            Ok(parsed) => {
                                let order = self.next_order();
                                if let Some(app) = self.apps.get_mut(root_app) {
                                    app.routes.push(RouteEntry {
                                        order,
                                        method: HttpMethod::from_http_verb(m),
                                        path: parsed,
                                        handlers: handlers.clone(),
                                    });
                                }
                            }
                            Err(err) => {
                                self.diagnostics.push(Diagnostic::error("E001", err, span));
                            }
                        }
                    }
                }
            }
            // 3. app.use(path?, ...handlers)
            "use" => {
                if call.arguments.is_empty() {
                    return;
                }
                let (path_str, handler_args) =
                    if let Some(p) = extract_string_arg(call.arguments.first()) {
                        (join_paths(prefix, &p), &call.arguments[1..])
                    } else {
                        let default_path = if prefix.is_empty() {
                            "*".to_string()
                        } else {
                            join_paths(prefix, "*")
                        };
                        (default_path, &call.arguments[..])
                    };

                match parse_path(&path_str) {
                    Ok(parsed) => {
                        let handlers = self.extract_handlers(handler_args);
                        let order = self.next_order();
                        if let Some(app) = self.apps.get_mut(root_app) {
                            app.middlewares.push(MiddlewareEntry {
                                order,
                                path: parsed,
                                except_paths: Vec::new(),
                                handlers,
                            });
                        }
                    }
                    Err(err) => {
                        self.diagnostics.push(Diagnostic::error("E001", err, span));
                    }
                }
            }
            // 4. app.route(subPrefix, subApp) — local OR cross-file imported sub-app
            "route" => {
                let Some(sub_prefix) = extract_string_arg(call.arguments.first()) else {
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        "Dynamic prefix in `app.route()` cannot be statically resolved",
                        span,
                    ));
                    return;
                };
                let sub_app_name = call.arguments.get(1).and_then(|arg| match arg {
                    Argument::Identifier(id) => Some(id.name.to_string()),
                    _ => None,
                });
                let Some(sub_name) = sub_app_name else {
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        "Sub-app in `app.route()` must be an identifier referencing a local or imported Hono app",
                        span,
                    ));
                    return;
                };
                let combined_prefix = join_paths(prefix, &sub_prefix);

                // Case A: Local sub-app in the same file
                if let Some(sub_state) = self.apps.get(&sub_name).cloned() {
                    let mut merged_mws = Vec::new();
                    for mw in sub_state.middlewares {
                        let joined = join_paths(&combined_prefix, &mw.path.raw);
                        if let Ok(parsed) = parse_path(&joined) {
                            merged_mws.push(MiddlewareEntry {
                                order: self.next_order(),
                                path: parsed,
                                except_paths: mw.except_paths,
                                handlers: mw.handlers,
                            });
                        }
                    }
                    let mut merged_routes = Vec::new();
                    for r in sub_state.routes {
                        let joined = join_paths(&combined_prefix, &r.path.raw);
                        if let Ok(parsed) = parse_path(&joined) {
                            merged_routes.push(RouteEntry {
                                order: self.next_order(),
                                method: r.method,
                                path: parsed,
                                handlers: r.handlers,
                            });
                        }
                    }
                    let mut merged_pending = Vec::new();
                    for p in sub_state.pending_route_imports {
                        merged_pending.push(PendingRouteImport {
                            order: self.next_order(),
                            prefix: join_paths(&combined_prefix, &p.prefix),
                            import_source: p.import_source,
                            imported_name: p.imported_name,
                        });
                    }

                    if let Some(app) = self.apps.get_mut(root_app) {
                        app.middlewares.extend(merged_mws);
                        app.routes.extend(merged_routes);
                        app.pending_route_imports.extend(merged_pending);
                    }
                    return;
                }

                // Case B: Imported cross-file sub-app!
                if let Some((import_idx, source_spec, imported_name)) =
                    self.imported_idents.get(&sub_name).cloned()
                {
                    if source_spec.starts_with('.') {
                        self.consumed_import_indices.insert(import_idx);
                        let order = self.next_order();
                        if let Some(app) = self.apps.get_mut(root_app) {
                            app.pending_route_imports.push(PendingRouteImport {
                                order,
                                prefix: combined_prefix,
                                import_source: source_spec,
                                imported_name,
                            });
                        }
                        return;
                    }
                }

                self.diagnostics.push(Diagnostic::warning(
                    "W001",
                    format!("Unknown sub-app `{sub_name}` passed to `app.route()`"),
                    span,
                ));
            }
            // 4.5. app.mount(path, fetchHandler) — mount external Fetch handler at prefix
            "mount" => {
                let Some(mount_path) = extract_string_arg(call.arguments.first()) else {
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        "Dynamic path in `app.mount()` cannot be statically resolved",
                        span,
                    ));
                    return;
                };
                let Some(handler_arg) = call.arguments.get(1) else {
                    return;
                };
                let hs = handler_arg.span();
                let handler_src = self.slice(hs.start, hs.end).trim().to_string();
                let combined_prefix = join_paths(prefix, &mount_path);
                let normalized = if combined_prefix.len() > 1 {
                    combined_prefix.trim_end_matches('/').to_string()
                } else {
                    combined_prefix.clone()
                };
                let wrapper_js = if normalized == "/" {
                    format!("(c) => ({handler_src})(c.req.raw, c.env, c.executionCtx)")
                } else {
                    let strip_len = normalized.len();
                    format!(
                        "(c) => {{ const __u = c.req.url, __ps = __u.indexOf(\"/\", 8), __q = __u.indexOf(\"?\", __ps); return ({handler_src})(new Request(__u.slice(0, __ps) + (c.req.path.length === {strip_len} ? (__q === -1 ? \"/\" : \"/\" + __u.slice(__q)) : __u.slice(__ps + {strip_len})), c.req.raw), c.env, c.executionCtx); }}"
                    )
                };
                let hid = format!("{}__h_{}", self.handler_prefix, self.handler_counter);
                self.handler_counter += 1;
                let handler = HandlerExpr {
                    id: hid,
                    js_code: wrapper_js,
                    from_module_scope: false,
                };
                if let Ok(exact_path) = parse_path(&normalized) {
                    let order = self.next_order();
                    if let Some(app) = self.apps.get_mut(root_app) {
                        app.routes.push(RouteEntry {
                            order,
                            method: HttpMethod::All,
                            path: exact_path,
                            handlers: vec![handler.clone()],
                        });
                    }
                }
                let wild_str = if normalized == "/" {
                    "/*".to_string()
                } else {
                    format!("{normalized}/*")
                };
                if let Ok(wild_path) = parse_path(&wild_str) {
                    let order = self.next_order();
                    if let Some(app) = self.apps.get_mut(root_app) {
                        app.routes.push(RouteEntry {
                            order,
                            method: HttpMethod::All,
                            path: wild_path,
                            handlers: vec![handler],
                        });
                    }
                }
            }
            // 5. app.notFound(handler)
            "notFound" => {
                if let Some(arg) = call.arguments.first() {
                    if let Some(expr) = arg.as_expression() {
                        let h = self.alloc_handler(expr);
                        if let Some(app) = self.apps.get_mut(root_app) {
                            app.not_found = Some(h);
                        }
                    }
                }
            }
            // 6. app.onError(handler)
            "onError" => {
                if let Some(arg) = call.arguments.first() {
                    if let Some(expr) = arg.as_expression() {
                        let h = self.alloc_handler(expr);
                        if let Some(app) = self.apps.get_mut(root_app) {
                            app.on_error = Some(h);
                        }
                    }
                }
            }
            other => {
                self.diagnostics.push(Diagnostic::warning(
                    "W001",
                    format!("Unsupported Hono method `app.{other}()` ignored"),
                    span,
                ));
            }
        }
    }

    fn extract_handlers(&mut self, args: &'a [Argument<'a>]) -> Vec<HandlerExpr> {
        let mut out = Vec::new();
        for arg in args {
            if let Some(expr) = arg.as_expression() {
                out.push(self.alloc_handler(expr));
            }
        }
        out
    }

    fn finish(mut self, target_export: Option<&ImportedName>) -> Result<AnalyzeResult, Vec<Diagnostic>> {
        let (target_name, export_kind) = if let Some(wanted) = target_export {
            let key = match wanted {
                ImportedName::Default => "default",
                ImportedName::Named(n) => n.as_str(),
            };
            let local = self.exported_apps.get(key).cloned().ok_or_else(|| {
                vec![Diagnostic::error(
                    "E002",
                    format!("Export `{key}` is not a statically known `new Hono()` instance"),
                    None,
                )]
            })?;
            let (root, _) = self
                .resolve_root_app_and_prefix(&local)
                .unwrap_or((local, String::new()));
            let kind = match wanted {
                ImportedName::Default => ExportKind::Default,
                ImportedName::Named(n) => ExportKind::Named(n.clone()),
            };
            (root, kind)
        } else if let Some((name, kind)) = self.exported_app.take() {
            let (root, _) = self
                .resolve_root_app_and_prefix(&name)
                .unwrap_or((name, String::new()));
            (root, kind)
        } else if let Some(first) = self.app_order.first() {
            (first.clone(), ExportKind::None)
        } else {
            return Err(vec![Diagnostic::error(
                "E002",
                "No `new Hono()` application instance found in source file",
                None,
            )]);
        };

        let state = self.apps.remove(&target_name).ok_or_else(|| {
            vec![Diagnostic::error(
                "E002",
                format!("Could not resolve Hono app `{target_name}`"),
                None,
            )]
        })?;

        let passthrough_imports: Vec<String> = self
            .imports
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| !self.consumed_import_indices.contains(idx))
            .map(|(_, rec)| rec.raw_stmt)
            .collect();

        let mut app = AppIR::new(state.name);
        app.strict = state.strict;
        app.routes = state.routes;
        app.middlewares = state.middlewares;
        app.pending_route_imports = state.pending_route_imports;
        app.not_found = state.not_found;
        app.on_error = state.on_error;
        app.passthrough_imports = passthrough_imports;
        app.passthrough_stmts = self.passthrough_stmts;
        app.dynamic_stmts = self.dynamic_stmts;
        app.export_kind = export_kind;

        // Check for shadowed dynamic routes (e.g. `/*` registered before later dynamic routes)
        let mut seen_catch_all: HashSet<String> = HashSet::new();
        for route in &app.routes {
            let m = route.method.as_str().to_string();
            if seen_catch_all.contains(&m) || seen_catch_all.contains("ALL") {
                if !route.path.is_static() {
                    self.diagnostics.push(Diagnostic::warning(
                        "W002",
                        format!(
                            "Route `{} {}` may be shadowed by an earlier catch-all `/*` route",
                            route.method.as_str(),
                            route.path.raw
                        ),
                        None,
                    ));
                }
            }
            if route.path.raw == "/*" || route.path.raw == "*" {
                seen_catch_all.insert(m);
            }
        }

        Ok(AnalyzeResult {
            app,
            diagnostics: self.diagnostics,
        })
    }
}

struct ChainStep<'a> {
    method: &'a str,
    call: &'a CallExpression<'a>,
}

/// Unwind `new Hono().get(...).post(...)` into `(new_expr, [get_call, post_call])` in execution order.
fn unwind_call_chain_from_new<'a>(
    call: &'a CallExpression<'a>,
) -> Option<(&'a oxc_ast::ast::NewExpression<'a>, Vec<ChainStep<'a>>)> {
    let mut steps = Vec::new();
    let mut current = call;

    loop {
        let Expression::StaticMemberExpression(member) = &current.callee else {
            return None;
        };
        steps.push(ChainStep {
            method: member.property.name.as_str(),
            call: current,
        });

        match &member.object {
            Expression::NewExpression(new_expr) => {
                steps.reverse();
                return Some((new_expr, steps));
            }
            Expression::CallExpression(inner_call) => {
                current = inner_call;
            }
            _ => return None,
        }
    }
}

/// Unwind `app.get(...).post(...)` into `("app", [get_call, post_call])` in execution order.
fn unwind_call_chain<'a>(call: &'a CallExpression<'a>) -> Option<(String, Vec<ChainStep<'a>>)> {
    let mut steps = Vec::new();
    let mut current = call;

    loop {
        let Expression::StaticMemberExpression(member) = &current.callee else {
            return None;
        };
        steps.push(ChainStep {
            method: member.property.name.as_str(),
            call: current,
        });

        match &member.object {
            Expression::Identifier(id) => {
                steps.reverse();
                return Some((id.name.to_string(), steps));
            }
            Expression::CallExpression(inner_call) => {
                current = inner_call;
            }
            _ => return None,
        }
    }
}

fn extract_string_arg(arg: Option<&Argument<'_>>) -> Option<String> {
    let arg = arg?;
    match arg.as_expression()? {
        Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            t.quasis.first().map(|q| q.value.raw.to_string())
        }
        _ => None,
    }
}

fn extract_string_or_array(arg: &Argument<'_>) -> Vec<String> {
    match arg.as_expression() {
        Some(Expression::StringLiteral(s)) => s
            .value
            .as_str()
            .map(|v| vec![v.to_string()])
            .unwrap_or_default(),
        Some(Expression::ArrayExpression(arr)) => arr
            .elements
            .iter()
            .filter_map(|el| match el.as_expression()? {
                Expression::StringLiteral(s) => s.value.as_str().map(str::to_string),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn extract_strict_option(args: &[Argument<'_>]) -> Option<bool> {
    let Expression::ObjectExpression(obj) = args.first()?.as_expression()? else {
        return None;
    };
    for prop in &obj.properties {
        if let ObjectPropertyKind::ObjectProperty(p) = prop {
            let key_matches = match &p.key {
                PropertyKey::StaticIdentifier(id) => id.name.as_str() == "strict",
                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str() == Some("strict"),
                _ => false,
            };
            if key_matches {
                if let Expression::BooleanLiteral(b) = &p.value {
                    return Some(b.value);
                }
            }
        }
    }
    None
}

/// Analyze a TypeScript or JavaScript source file into a static `AppIR`.
pub fn analyze_source(source: &str, filename: &str) -> Result<AnalyzeResult, Vec<Diagnostic>> {
    analyze_source_with_options(source, filename, "", None)
}

/// Analyze a module with a custom handler identifier prefix and optional target export.
pub fn analyze_source_with_options(
    source: &str,
    filename: &str,
    handler_prefix: &str,
    target_export: Option<&ImportedName>,
) -> Result<AnalyzeResult, Vec<Diagnostic>> {
    let js_source = transpile_to_js(source, filename)?;

    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &js_source, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        let diags = parsed
            .diagnostics
            .into_iter()
            .map(|e| Diagnostic::error("E000", format!("JS re-parse error: {e}"), None))
            .collect();
        return Err(diags);
    }

    let mut analyzer = Analyzer::new(&js_source, handler_prefix);
    analyzer.analyze_program(&parsed.program.body);
    analyzer.finish(target_export)
}
