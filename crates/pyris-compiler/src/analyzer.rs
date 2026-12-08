//! Static AST analyzer for Hono-compatible TypeScript/JavaScript sources using `oxc`.

use std::collections::HashMap;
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
use crate::ir::{AppIR, ExportKind, HandlerExpr, HttpMethod, MiddlewareEntry, RouteEntry};
use crate::path::{join_paths, parse_path};

/// Result of analyzing a single source file.
pub struct AnalyzeResult {
    pub app: AppIR,
    pub diagnostics: Vec<Diagnostic>,
}

/// Strip TypeScript types and JSX (if any) into clean ESM JavaScript using `oxc`.
fn transpile_to_js(source: &str, filename: &str) -> Result<String, Vec<Diagnostic>> {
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

    let transform_options = TransformOptions::default();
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
            not_found: None,
            on_error: None,
        }
    }
}

struct Analyzer<'a> {
    source: &'a str,
    hono_ctors: Vec<String>,
    apps: HashMap<String, AppState>,
    app_order: Vec<String>,
    order_counter: usize,
    handler_counter: usize,
    passthrough_imports: Vec<String>,
    passthrough_stmts: Vec<String>,
    exported_app: Option<(String, ExportKind)>,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Analyzer<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            hono_ctors: Vec::new(),
            apps: HashMap::new(),
            app_order: Vec::new(),
            order_counter: 0,
            handler_counter: 0,
            passthrough_imports: Vec::new(),
            passthrough_stmts: Vec::new(),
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
        let id = format!("__h_{}", self.handler_counter);
        self.handler_counter += 1;
        let span = expr.span();
        HandlerExpr {
            id,
            js_code: self.slice(span.start, span.end).trim().to_string(),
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
                        self.passthrough_imports.push(format!(
                            "import {{ {} }} from {:?};",
                            remaining.join(", "),
                            pkg
                        ));
                    }
                } else {
                    let sp = import_decl.span();
                    self.passthrough_imports
                        .push(self.slice(sp.start, sp.end).to_string());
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
                // Check `export { app }`
                if export_named.specifiers.len() == 1 {
                    let spec = &export_named.specifiers[0];
                    let local = spec.local.name().as_str();
                    if self.apps.contains_key(local) {
                        self.exported_app = Some((
                            local.to_string(),
                            ExportKind::Named(spec.exported.name().to_string()),
                        ));
                        return;
                    }
                }
                let sp = export_named.span();
                self.passthrough_stmts
                    .push(self.slice(sp.start, sp.end).to_string());
            }
            Statement::ExportDefaultDeclaration(export_default) => {
                if let ExportDefaultDeclarationKind::Identifier(id) = &export_default.declaration {
                    let name = id.name.as_str();
                    if self.apps.contains_key(name) {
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
                    self.passthrough_stmts
                        .push(self.slice(sp.start, sp.end).to_string());
                }
            }
            other => {
                let sp = other.span();
                self.passthrough_stmts
                    .push(self.slice(sp.start, sp.end).to_string());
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
                        self.exported_app = Some((var_name.clone(), ExportKind::Named(var_name)));
                    }
                    return true;
                }
            }
        }

        // Case 2: `const api = app.basePath('/api')`
        if let Expression::CallExpression(call) = init {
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

    fn apply_app_method(
        &mut self,
        root_app: &str,
        prefix: &str,
        method_name: &str,
        call: &'a CallExpression<'a>,
    ) {
        let span = Some((call.span.start, call.span.end));

        // 1. Standard HTTP verb methods: get, post, put, delete, patch, options, all
        if let Some(http_method) = HttpMethod::from_method_name(method_name) {
            let Some(path_str) = extract_string_arg(call.arguments.first()) else {
                self.diagnostics.push(Diagnostic::warning(
                    "W001",
                    format!("Dynamic path in `app.{method_name}()` is not yet statically supported"),
                    span,
                ));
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
                                handlers,
                            });
                        }
                    }
                    Err(err) => {
                        self.diagnostics.push(Diagnostic::error("E001", err, span));
                    }
                }
            }
            // 4. app.route(subPrefix, subApp)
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
                        "Sub-app in `app.route()` must be a local Hono instance identifier (cross-file support arrives in Phase 2)",
                        span,
                    ));
                    return;
                };
                let combined_prefix = join_paths(prefix, &sub_prefix);
                let Some(sub_state) = self.apps.get(&sub_name).cloned() else {
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        format!("Unknown sub-app `{sub_name}` passed to `app.route()`"),
                        span,
                    ));
                    return;
                };

                // Merge sub-app middlewares & routes with combined prefix
                let mut merged_mws = Vec::new();
                for mw in sub_state.middlewares {
                    let joined = join_paths(&combined_prefix, &mw.path.raw);
                    if let Ok(parsed) = parse_path(&joined) {
                        merged_mws.push(MiddlewareEntry {
                            order: self.next_order(),
                            path: parsed,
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

                if let Some(app) = self.apps.get_mut(root_app) {
                    app.middlewares.extend(merged_mws);
                    app.routes.extend(merged_routes);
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
                    format!("Unsupported Hono method `app.{other}()` ignored in Phase 1"),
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

    fn finish(mut self) -> Result<AnalyzeResult, Vec<Diagnostic>> {
        let (target_name, export_kind) = if let Some((name, kind)) = self.exported_app.take() {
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

        let mut app = AppIR::new(state.name);
        app.strict = state.strict;
        app.routes = state.routes;
        app.middlewares = state.middlewares;
        app.not_found = state.not_found;
        app.on_error = state.on_error;
        app.passthrough_imports = self.passthrough_imports;
        app.passthrough_stmts = self.passthrough_stmts;
        app.export_kind = export_kind;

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
                PropertyKey::StringLiteral(s) => s.value.as_str() == Some("strict"),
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

    let mut analyzer = Analyzer::new(&js_source);
    analyzer.analyze_program(&parsed.program.body);
    analyzer.finish()
}
