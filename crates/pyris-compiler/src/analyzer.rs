//! Static AST analyzer for Hono-compatible TypeScript/JavaScript sources using `oxc`.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrowFunctionBody, BindingPattern, CallExpression, Declaration,
    ExportDefaultDeclarationKind, Expression, Function, ImportDeclarationSpecifier,
    ObjectMethodKind, ObjectPropertyKind, PropertyKey, Statement, UnaryOperator,
    VariableDeclarationKind,
};
use oxc_codegen::Codegen;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType};
use oxc_transformer::{TransformOptions, Transformer};

use crate::diagnostics::Diagnostic;
use crate::handler_helpers::{
    adapt_define_handler_final, adapt_define_handler_form2_final,
    extract_define_handler_form2_options, ExternalBindings,
};
use crate::ir::{
    AppIR, DefineHandlerForm2, ExportKind, HandlerExpr, HttpMethod, ImportedName, MiddlewareEntry,
    PendingRouteImport, RouteEntry,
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
    sub_on_errors: Vec<HandlerExpr>,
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
            sub_on_errors: Vec::new(),
        }
    }
}

#[derive(Clone)]
enum FactoryInitFn<'a> {
    Expr(&'a Expression<'a>),
    Func(&'a Function<'a>),
    ExternalJs(String),
}

#[derive(Clone)]
struct FactoryInit<'a> {
    default_strict: Option<bool>,
    init_fn: Option<FactoryInitFn<'a>>,
}

#[derive(Debug, Clone)]
struct ImportRecord {
    raw_stmt: String,
}

struct Analyzer<'a> {
    source: &'a str,
    handler_prefix: String,
    hono_ctors: Vec<String>,
    factory_ctors: Vec<String>,
    factory_class_ctors: Vec<String>,
    mw_identity_fns: Vec<String>,
    define_handler_fns: Vec<String>,
    compose_handlers_fns: Vec<String>,
    /// Tracked local names imported from `"hono/combine"` -> `"every" | "some" | "except"`.
    combine_fns: HashMap<String, &'static str>,
    /// Tracked `const f = createFactory(...)` / `new Factory(...)` (with optional `defaultAppOptions` & `initApp`).
    factories: HashMap<String, FactoryInit<'a>>,
    /// Tracked `const mw = createMiddleware(fn)` / `defineMiddleware(fn)` / `f.createMiddleware(fn)`
    /// as well as top-level `const` / `function` handlers, middlewares, and pure factory bindings.
    mw_bindings: HashMap<String, String>,
    /// Names from `mw_bindings` that were actually substituted into a route/middleware/combine site.
    used_mw_bindings: std::cell::RefCell<HashSet<String>>,
    /// Tracked `const h = defineHandler(...)` / `f.defineHandler(...)` / `composeHandlers(...)`.
    handler_chain_bindings: HashMap<String, Vec<String>>,
    /// `const h = defineHandler({ ... })(...mws, final)` -> `(original_js, DefineHandlerForm2)`
    form2_bindings: HashMap<String, (String, DefineHandlerForm2)>,
    /// Tracked `const handlers = f.createHandlers(h1, h2, ...)`.
    handler_list_bindings: HashMap<String, Vec<String>>,
    /// Candidate relative imports whose specifiers were all resolved into `ExternalBindings`:
    /// `import_idx -> local_names` (pruned in `finish()` if no local name remains referenced).
    prunable_external_imports: Vec<(usize, Vec<String>)>,
    /// Candidate top-level `const` declarations in `passthrough_stmts` that can be pruned in
    /// `finish()` if their bound variable is never referenced elsewhere: `(var_name, stmt_idx)`.
    prunable_var_stmts: Vec<(String, usize)>,
    /// Candidate top-level plain `const` / `function` declarations in `passthrough_stmts` that can
    /// be pruned in `finish()` ONLY if they were actually substituted via `mw_bindings` AND are
    /// never referenced elsewhere: `(var_name, stmt_idx)`.
    prunable_inlined_stmts: Vec<(String, usize)>,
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
            factory_ctors: Vec::new(),
            factory_class_ctors: Vec::new(),
            mw_identity_fns: Vec::new(),
            define_handler_fns: Vec::new(),
            compose_handlers_fns: Vec::new(),
            combine_fns: HashMap::new(),
            factories: HashMap::new(),
            mw_bindings: HashMap::new(),
            used_mw_bindings: std::cell::RefCell::new(HashSet::new()),
            handler_chain_bindings: HashMap::new(),
            form2_bindings: HashMap::new(),
            handler_list_bindings: HashMap::new(),
            prunable_external_imports: Vec::new(),
            prunable_var_stmts: Vec::new(),
            prunable_inlined_stmts: Vec::new(),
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

    fn seed_external_bindings(&mut self, external: &ExternalBindings) {
        for (k, v) in &external.mw_bindings {
            self.mw_bindings.insert(k.clone(), v.clone());
        }
        for (k, v) in &external.handler_chain_bindings {
            self.handler_chain_bindings.insert(k.clone(), v.clone());
        }
        for (k, v) in &external.handler_list_bindings {
            self.handler_list_bindings.insert(k.clone(), v.clone());
        }
        for (k, spec) in &external.factories {
            self.factories.insert(
                k.clone(),
                FactoryInit {
                    default_strict: spec.default_strict,
                    init_fn: spec.init_app_js.clone().map(FactoryInitFn::ExternalJs),
                },
            );
        }
        for (pkg, imported) in &external.synthetic_imports {
            self.imports.push(ImportRecord {
                raw_stmt: format!(
                    "import {{ {imported} as __pyris_ext_{imported} }} from {pkg:?};"
                ),
            });
        }
    }

    fn has_external_binding(&self, local_name: &str) -> bool {
        self.mw_bindings.contains_key(local_name)
            || self.handler_chain_bindings.contains_key(local_name)
            || self.handler_list_bindings.contains_key(local_name)
            || self.factories.contains_key(local_name)
    }

    fn slice(&self, start: u32, end: u32) -> &'a str {
        &self.source[start as usize..end as usize]
    }

    fn next_order(&mut self) -> usize {
        let cur = self.order_counter;
        self.order_counter += 1;
        cur
    }

    fn alloc_handler_js(&mut self, js_code: String) -> HandlerExpr {
        let id = format!("{}__h_{}", self.handler_prefix, self.handler_counter);
        self.handler_counter += 1;
        HandlerExpr {
            id,
            js_code,
            from_module_scope: false,
            form2: None,
        }
    }

    fn alloc_handler_form2(&mut self, js_code: String, form2: DefineHandlerForm2) -> HandlerExpr {
        let id = format!("{}__h_{}", self.handler_prefix, self.handler_counter);
        self.handler_counter += 1;
        HandlerExpr {
            id,
            js_code,
            from_module_scope: false,
            form2: Some(Box::new(form2)),
        }
    }

    fn alloc_handler(&mut self, expr: &'a Expression<'a>) -> HandlerExpr {
        let js_code = self.resolve_handler_js(expr);
        self.alloc_handler_js(js_code)
    }

    fn try_match_factory_init(&self, expr: &'a Expression<'a>) -> Option<FactoryInit<'a>> {
        match strip_parens(expr) {
            Expression::CallExpression(call) => {
                let Expression::Identifier(callee_id) = strip_parens(&call.callee) else {
                    return None;
                };
                if self.factory_ctors.iter().any(|c| c == callee_id.name.as_str()) {
                    extract_factory_init(&call.arguments)
                } else {
                    None
                }
            }
            Expression::NewExpression(new_expr) => {
                let Expression::Identifier(callee_id) = strip_parens(&new_expr.callee) else {
                    return None;
                };
                if self
                    .factory_class_ctors
                    .iter()
                    .any(|c| c == callee_id.name.as_str())
                {
                    extract_factory_init(&new_expr.arguments)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn is_tracked_factory_expr(&self, expr: &'a Expression<'a>) -> bool {
        match strip_parens(expr) {
            Expression::Identifier(id) => self.factories.contains_key(id.name.as_str()),
            other => self.try_match_factory_init(other).is_some(),
        }
    }

    fn try_match_factory_create_app(
        &self,
        call: &'a CallExpression<'a>,
    ) -> Option<(bool, Option<FactoryInitFn<'a>>)> {
        let Expression::StaticMemberExpression(member) = strip_parens(&call.callee) else {
            return None;
        };
        if member.property.name.as_str() != "createApp" {
            return None;
        }
        let f_init = match strip_parens(&member.object) {
            Expression::Identifier(id) => self.factories.get(id.name.as_str())?.clone(),
            other => self.try_match_factory_init(other)?,
        };
        let strict = extract_strict_option(&call.arguments)
            .or(f_init.default_strict)
            .unwrap_or(true);
        Some((strict, f_init.init_fn))
    }

    fn apply_factory_init_fn(&mut self, var_name: &str, init_fn: FactoryInitFn<'a>) -> bool {
        match init_fn {
            FactoryInitFn::Func(func) => self.apply_factory_init_function(var_name, func),
            FactoryInitFn::ExternalJs(js) => self.replay_external_init_app(var_name, &js),
            FactoryInitFn::Expr(expr) => match strip_parens(expr) {
                Expression::ArrowFunctionExpression(arrow) => {
                    if arrow.r#async
                        || arrow.params.items.len() != 1
                        || arrow.params.rest.is_some()
                    {
                        return false;
                    }
                    let BindingPattern::BindingIdentifier(param_id) =
                        &arrow.params.items[0].pattern
                    else {
                        return false;
                    };
                    let param_name = param_id.name.as_str();
                    match &arrow.body {
                        ArrowFunctionBody::FunctionBody(fb) => {
                            self.replay_init_app_body(var_name, param_name, &fb.statements)
                        }
                        other => {
                            let Some(e) = other.as_expression() else {
                                return false;
                            };
                            self.replay_init_app_expr(var_name, param_name, e)
                        }
                    }
                }
                Expression::FunctionExpression(func) => {
                    self.apply_factory_init_function(var_name, func)
                }
                _ => false,
            },
        }
    }

    fn apply_factory_init_function(&mut self, var_name: &str, func: &'a Function<'a>) -> bool {
        if func.r#async
            || func.generator
            || func.params.items.len() != 1
            || func.params.rest.is_some()
        {
            return false;
        }
        let BindingPattern::BindingIdentifier(param_id) = &func.params.items[0].pattern else {
            return false;
        };
        let Some(body) = &func.body else {
            return true;
        };
        self.replay_init_app_body(var_name, param_id.name.as_str(), &body.statements)
    }

    fn replay_external_init_app(&mut self, var_name: &str, init_js: &str) -> bool {
        let wrapper = format!("const __pyris_ext_init = ({init_js});");
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, &wrapper, SourceType::mjs()).parse();
        if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
            return false;
        }
        let Statement::VariableDeclaration(vd) = &parsed.program.body[0] else {
            return false;
        };
        let Some(init_expr) = vd.declarations.first().and_then(|d| d.init.as_ref()) else {
            return false;
        };
        let strict = self.apps.get(var_name).map(|a| a.strict).unwrap_or(true);
        let mut tmp = Analyzer::new(&wrapper, self.handler_prefix.clone());
        tmp.order_counter = self.order_counter;
        tmp.handler_counter = self.handler_counter;
        tmp.mw_bindings = self.mw_bindings.clone();
        tmp.combine_fns = self.combine_fns.clone();
        tmp.handler_chain_bindings = self.handler_chain_bindings.clone();
        tmp.handler_list_bindings = self.handler_list_bindings.clone();
        tmp.apps
            .insert("__ext_app".to_string(), AppState::new("__ext_app".to_string(), strict));
        if !tmp.apply_factory_init_fn("__ext_app", FactoryInitFn::Expr(init_expr)) {
            return false;
        }
        self.used_mw_bindings
            .borrow_mut()
            .extend(tmp.used_mw_bindings.into_inner());
        self.order_counter = tmp.order_counter;
        self.handler_counter = tmp.handler_counter;
        if let (Some(src_state), Some(dst_state)) =
            (tmp.apps.remove("__ext_app"), self.apps.get_mut(var_name))
        {
            dst_state.routes.extend(src_state.routes);
            dst_state.middlewares.extend(src_state.middlewares);
            if src_state.not_found.is_some() {
                dst_state.not_found = src_state.not_found;
            }
            if src_state.on_error.is_some() {
                dst_state.on_error = src_state.on_error;
            }
            dst_state.sub_on_errors.extend(src_state.sub_on_errors);
        }
        true
    }

    fn replay_init_app_expr(
        &mut self,
        var_name: &str,
        param_name: &str,
        expr: &'a Expression<'a>,
    ) -> bool {
        let mut alias_guard = None;
        if param_name != var_name {
            let prev = self.apps.remove(param_name);
            let strict = self.apps.get(var_name).map(|a| a.strict).unwrap_or(true);
            let mut alias = AppState::new(param_name.to_string(), strict);
            alias.parent = Some(var_name.to_string());
            self.apps.insert(param_name.to_string(), alias);
            alias_guard = Some(prev);
        }
        let stripped = strip_parens(expr);
        let ok = is_undefined_expr(stripped)
            || matches!(stripped, Expression::Identifier(id) if id.name.as_str() == param_name)
            || self.try_handle_call_chain(stripped);
        if let Some(prev) = alias_guard {
            self.apps.remove(param_name);
            if let Some(old_state) = prev {
                self.apps.insert(param_name.to_string(), old_state);
            }
        }
        ok
    }

    fn replay_init_app_body(
        &mut self,
        var_name: &str,
        param_name: &str,
        stmts: &'a [Statement<'a>],
    ) -> bool {
        let mut alias_guard = None;
        if param_name != var_name {
            let prev = self.apps.remove(param_name);
            let strict = self.apps.get(var_name).map(|a| a.strict).unwrap_or(true);
            let mut alias = AppState::new(param_name.to_string(), strict);
            alias.parent = Some(var_name.to_string());
            self.apps.insert(param_name.to_string(), alias);
            alias_guard = Some(prev);
        }

        let mut ok = true;
        for stmt in stmts {
            match stmt {
                Statement::EmptyStatement(_) => {}
                Statement::ExpressionStatement(es) => {
                    if !self.try_handle_call_chain(&es.expression) {
                        ok = false;
                        break;
                    }
                }
                Statement::ReturnStatement(ret) => {
                    if let Some(arg) = &ret.argument {
                        let stripped = strip_parens(arg);
                        let is_noop_return = is_undefined_expr(stripped)
                            || matches!(stripped, Expression::Identifier(id) if id.name.as_str() == param_name)
                            || self.try_handle_call_chain(stripped);
                        if !is_noop_return {
                            ok = false;
                            break;
                        }
                    }
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }

        if let Some(prev) = alias_guard {
            self.apps.remove(param_name);
            if let Some(old_state) = prev {
                self.apps.insert(param_name.to_string(), old_state);
            }
        }
        ok
    }

    fn unwrap_mw_identity_expr(&self, expr: &'a Expression<'a>) -> &'a Expression<'a> {
        let mut cur = strip_parens(expr);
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
            let is_identity = match strip_parens(&call.callee) {
                Expression::Identifier(id) => {
                    self.mw_identity_fns.iter().any(|f| f == id.name.as_str())
                }
                Expression::StaticMemberExpression(member) => {
                    matches!(
                        member.property.name.as_str(),
                        "createMiddleware" | "defineMiddleware"
                    ) && self.is_tracked_factory_expr(&member.object)
                }
                _ => false,
            };
            if is_identity {
                cur = strip_parens(inner);
            } else {
                break;
            }
        }
        cur
    }

    fn resolve_handler_js(&self, expr: &'a Expression<'a>) -> String {
        let unwrapped = self.unwrap_mw_identity_expr(expr);
        if let Expression::Identifier(id) = unwrapped {
            if let Some(bound_js) = self.mw_bindings.get(id.name.as_str()) {
                self.used_mw_bindings
                    .borrow_mut()
                    .insert(id.name.to_string());
                return bound_js.clone();
            }
        }
        if let Expression::CallExpression(call) = unwrapped {
            if let Some(resolved) = self.resolve_combine_call_js(call) {
                return resolved;
            }
        }
        let span = unwrapped.span();
        self.slice(span.start, span.end).trim().to_string()
    }

    fn resolve_combine_call_js(&self, call: &'a CallExpression<'a>) -> Option<String> {
        let Expression::Identifier(callee_id) = strip_parens(&call.callee) else {
            return None;
        };
        let kind = *self.combine_fns.get(callee_id.name.as_str())?;
        if call.arguments.is_empty() {
            return None;
        }
        let mut resolved_args = Vec::with_capacity(call.arguments.len());
        for (idx, arg) in call.arguments.iter().enumerate() {
            let arg_expr = arg.as_expression()?;
            if kind == "except" && idx == 0 {
                resolved_args.push(self.resolve_except_cond_js(arg_expr)?);
            } else {
                resolved_args.push(self.resolve_handler_js(arg_expr));
            }
        }
        Some(format!(
            "{}({})",
            callee_id.name.as_str(),
            resolved_args.join(", ")
        ))
    }

    fn resolve_except_cond_js(&self, expr: &'a Expression<'a>) -> Option<String> {
        match strip_parens(expr) {
            Expression::Identifier(id) => {
                if let Some(bound_js) = self.mw_bindings.get(id.name.as_str()) {
                    self.used_mw_bindings
                        .borrow_mut()
                        .insert(id.name.to_string());
                    return Some(bound_js.clone());
                }
                Some(id.name.to_string())
            }
            Expression::ArrayExpression(arr) => {
                let mut elems = Vec::with_capacity(arr.elements.len());
                for elem in &arr.elements {
                    let elem_expr = elem.as_expression()?;
                    elems.push(self.resolve_except_cond_js(elem_expr)?);
                }
                Some(format!("[{}]", elems.join(", ")))
            }
            other => {
                let sp = other.span();
                Some(self.slice(sp.start, sp.end).trim().to_string())
            }
        }
    }

    fn is_pure_mw_factory_call(&self, call: &'a CallExpression<'a>) -> bool {
        let Expression::Identifier(callee_id) = strip_parens(&call.callee) else {
            return false;
        };
        let Some((_, pkg, _)) = self.imported_idents.get(callee_id.name.as_str()) else {
            return false;
        };
        if !is_known_pure_mw_pkg(pkg.as_str()) {
            return false;
        }
        call.arguments
            .iter()
            .all(|arg| arg.as_expression().is_some_and(|e| self.is_pure_factory_expr(e)))
    }

    fn is_pure_factory_expr(&self, expr: &'a Expression<'a>) -> bool {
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
                tpl.expressions.iter().all(|e| self.is_pure_factory_expr(e))
            }
            Expression::ArrayExpression(arr) => arr
                .elements
                .iter()
                .all(|el| el.as_expression().is_some_and(|e| self.is_pure_factory_expr(e))),
            Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    return false;
                };
                let key_ok = p
                    .key
                    .as_expression()
                    .is_none_or(|e| self.is_pure_factory_expr(e));
                key_ok && self.is_pure_factory_expr(&p.value)
            }),
            Expression::UnaryExpression(u) => {
                !matches!(u.operator, oxc_ast::ast::UnaryOperator::Delete)
                    && self.is_pure_factory_expr(&u.argument)
            }
            Expression::BinaryExpression(b) => {
                self.is_pure_factory_expr(&b.left) && self.is_pure_factory_expr(&b.right)
            }
            Expression::LogicalExpression(l) => {
                self.is_pure_factory_expr(&l.left) && self.is_pure_factory_expr(&l.right)
            }
            Expression::ConditionalExpression(c) => {
                self.is_pure_factory_expr(&c.test)
                    && self.is_pure_factory_expr(&c.consequent)
                    && self.is_pure_factory_expr(&c.alternate)
            }
            Expression::StaticMemberExpression(m) => self.is_pure_factory_expr(&m.object),
            Expression::CallExpression(inner) => {
                self.is_pure_mw_factory_call(inner)
                    || self.unwrap_mw_identity_expr(expr).span() != strip_parens(expr).span()
            }
            _ => false,
        }
    }

    fn resolve_handler_chain_js(&self, expr: &'a Expression<'a>) -> Vec<String> {
        if let Some(chain) = self.try_extract_handler_chain(expr) {
            return chain;
        }
        let unwrapped = self.unwrap_mw_identity_expr(expr);
        if let Expression::Identifier(id) = unwrapped {
            if let Some(chain) = self.handler_chain_bindings.get(id.name.as_str()) {
                return chain.clone();
            }
        }
        vec![self.resolve_handler_js(unwrapped)]
    }

    fn try_extract_define_handler_form2(&self, expr: &'a Expression<'a>) -> Option<DefineHandlerForm2> {
        let Expression::CallExpression(outer_call) = strip_parens(expr) else {
            return None;
        };
        if outer_call.arguments.is_empty() {
            return None;
        }
        let Expression::CallExpression(inner_call) = strip_parens(&outer_call.callee) else {
            return None;
        };
        if inner_call.arguments.len() != 1 {
            return None;
        }
        let is_define = match strip_parens(&inner_call.callee) {
            Expression::Identifier(id) => {
                self.define_handler_fns.iter().any(|f| f == id.name.as_str())
            }
            Expression::StaticMemberExpression(member) => {
                member.property.name.as_str() == "defineHandler"
                    && self.is_tracked_factory_expr(&member.object)
            }
            _ => false,
        };
        if !is_define {
            return None;
        }
        let opts_expr = inner_call.arguments[0].as_expression()?;
        let (inputs, fn_targets, response) =
            extract_define_handler_form2_options(opts_expr, self.source)?;

        let last_idx = outer_call.arguments.len() - 1;
        let final_expr = outer_call.arguments[last_idx].as_expression()?;
        let final_handler_js =
            adapt_define_handler_form2_final(final_expr, self.source, response.as_deref())?;

        let mut mws = Vec::new();
        for arg in &outer_call.arguments[..last_idx] {
            match arg {
                Argument::SpreadElement(spread) => {
                    if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                        if let Some(items) = self.handler_list_bindings.get(id.name.as_str()) {
                            mws.extend(items.iter().cloned());
                            continue;
                        }
                    }
                    if let Some(items) = self.try_extract_factory_create_handlers(&spread.argument) {
                        mws.extend(items);
                        continue;
                    }
                    return None;
                }
                other => {
                    let e = other.as_expression()?;
                    mws.extend(self.resolve_handler_chain_js(e));
                }
            }
        }

        Some(DefineHandlerForm2 {
            inputs,
            fn_targets,
            response,
            mws,
            final_handler_js,
        })
    }

    fn try_extract_handler_chain(&self, expr: &'a Expression<'a>) -> Option<Vec<String>> {
        let Expression::CallExpression(call) = strip_parens(expr) else {
            return None;
        };
        if call.arguments.is_empty() {
            return None;
        }
        let is_define = match strip_parens(&call.callee) {
            Expression::Identifier(id) => {
                self.define_handler_fns.iter().any(|f| f == id.name.as_str())
            }
            Expression::StaticMemberExpression(member) => {
                member.property.name.as_str() == "defineHandler"
                    && self.is_tracked_factory_expr(&member.object)
            }
            _ => false,
        };
        let is_compose = match strip_parens(&call.callee) {
            Expression::Identifier(id) => self
                .compose_handlers_fns
                .iter()
                .any(|f| f == id.name.as_str()),
            _ => false,
        };
        if !is_define && !is_compose {
            return None;
        }

        if is_define {
            // Form 2 (`defineHandler({ param, query, ... })`) starts with an ObjectExpression.
            let first_expr = call.arguments[0].as_expression()?;
            if matches!(strip_parens(first_expr), Expression::ObjectExpression(_)) {
                return None;
            }
            let last_idx = call.arguments.len() - 1;
            let final_expr = call.arguments[last_idx].as_expression()?;
            let adapted_final = adapt_define_handler_final(final_expr, self.source)?;
            let mut out = Vec::new();
            for arg in &call.arguments[..last_idx] {
                match arg {
                    Argument::SpreadElement(spread) => {
                        if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                            if let Some(items) = self.handler_list_bindings.get(id.name.as_str()) {
                                out.extend(items.iter().cloned());
                                continue;
                            }
                        }
                        if let Some(items) =
                            self.try_extract_factory_create_handlers(&spread.argument)
                        {
                            out.extend(items);
                            continue;
                        }
                        return None;
                    }
                    other => {
                        let e = other.as_expression()?;
                        out.extend(self.resolve_handler_chain_js(e));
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
                            if let Some(items) = self.handler_list_bindings.get(id.name.as_str()) {
                                out.extend(items.iter().cloned());
                                continue;
                            }
                        }
                        if let Some(items) =
                            self.try_extract_factory_create_handlers(&spread.argument)
                        {
                            out.extend(items);
                            continue;
                        }
                        return None;
                    }
                    other => {
                        let e = other.as_expression()?;
                        out.extend(self.resolve_handler_chain_js(e));
                    }
                }
            }
            Some(out)
        }
    }

    fn try_extract_factory_create_handlers(&self, expr: &'a Expression<'a>) -> Option<Vec<String>> {
        let Expression::CallExpression(call) = strip_parens(expr) else {
            return None;
        };
        let Expression::StaticMemberExpression(member) = strip_parens(&call.callee) else {
            return None;
        };
        if member.property.name.as_str() != "createHandlers"
            || !self.is_tracked_factory_expr(&member.object)
        {
            return None;
        }
        let mut out = Vec::new();
        for arg in &call.arguments {
            match arg {
                Argument::SpreadElement(spread) => {
                    if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                        if let Some(items) = self.handler_list_bindings.get(id.name.as_str()) {
                            out.extend(items.iter().cloned());
                            continue;
                        }
                    }
                    if let Some(items) = self.try_extract_factory_create_handlers(&spread.argument)
                    {
                        out.extend(items);
                        continue;
                    }
                    return None;
                }
                other => {
                    let Some(arg_expr) = other.as_expression() else {
                        return None;
                    };
                    if is_undefined_expr(arg_expr) {
                        continue;
                    }
                    out.extend(self.resolve_handler_chain_js(arg_expr));
                }
            }
        }
        Some(out)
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
        // Pre-register top-level hoisted function declarations (plain & exported)
        // so handlers/middlewares declared below `app.get(...)` / `app.onError(...)` resolve cleanly.
        for stmt in stmts {
            let fn_decl = match stmt {
                Statement::FunctionDeclaration(f) => Some(f.as_ref()),
                Statement::ExportDeclaration(e) => match &e.declaration {
                    Declaration::FunctionDeclaration(f) => Some(f.as_ref()),
                    _ => None,
                },
                _ => None,
            };
            if let Some(f) = fn_decl {
                if !f.generator {
                    if let Some(id) = &f.id {
                        let name = id.name.as_str();
                        if !has_reassignment(self.source, name) {
                            let sp = f.span();
                            let id_sp = id.span;
                            let after_id = self.slice(id_sp.end, sp.end);
                            let fn_js = if !crate::jsx_aot::contains_ident(after_id, name) {
                                format!("{}{}", self.slice(sp.start, id_sp.start).trim_end(), after_id)
                            } else {
                                self.slice(sp.start, sp.end).trim().to_string()
                            };
                            self.mw_bindings.insert(name.to_string(), fn_js);
                        }
                    }
                }
            }
        }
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
                    let mut import_locals: Vec<String> = Vec::new();
                    let mut all_resolved_external = false;
                    if let Some(specifiers) = &import_decl.specifiers {
                        all_resolved_external =
                            (pkg.starts_with("./") || pkg.starts_with("../"))
                                && !specifiers.is_empty();
                        for spec in specifiers {
                            match spec {
                                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                                    let local = d.local.name.to_string();
                                    if !self.has_external_binding(&local) {
                                        all_resolved_external = false;
                                    }
                                    import_locals.push(local.clone());
                                    self.imported_idents.insert(
                                        local,
                                        (import_idx, pkg.to_string(), ImportedName::Default),
                                    );
                                }
                                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                                    let local = s.local.name.to_string();
                                    let imported_str = s.imported.name().as_str();
                                    if pkg == "hono/factory" {
                                        match imported_str {
                                            "createFactory" => {
                                                self.factory_ctors.push(local.clone());
                                            }
                                            "Factory" => {
                                                self.factory_class_ctors.push(local.clone());
                                            }
                                            "createMiddleware" => {
                                                self.mw_identity_fns.push(local.clone());
                                            }
                                            _ => {}
                                        }
                                    } else if pkg == "hono/handler" {
                                        match imported_str {
                                            "defineMiddleware" => {
                                                self.mw_identity_fns.push(local.clone());
                                            }
                                            "defineHandler" => {
                                                self.define_handler_fns.push(local.clone());
                                            }
                                            "composeHandlers" => {
                                                self.compose_handlers_fns.push(local.clone());
                                            }
                                            _ => {}
                                        }
                                    } else if pkg == "hono/combine" {
                                        match imported_str {
                                            "every" => {
                                                self.combine_fns.insert(local.clone(), "every");
                                            }
                                            "some" => {
                                                self.combine_fns.insert(local.clone(), "some");
                                            }
                                            "except" => {
                                                self.combine_fns.insert(local.clone(), "except");
                                            }
                                            _ => {}
                                        }
                                    }
                                    if !self.has_external_binding(&local) {
                                        all_resolved_external = false;
                                    }
                                    import_locals.push(local.clone());
                                    let imported =
                                        ImportedName::Named(s.imported.name().to_string());
                                    self.imported_idents.insert(
                                        local,
                                        (import_idx, pkg.to_string(), imported),
                                    );
                                }
                                _ => {
                                    all_resolved_external = false;
                                }
                            }
                        }
                    }
                    if all_resolved_external && !import_locals.is_empty() {
                        self.prunable_external_imports
                            .push((import_idx, import_locals));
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
            Statement::FunctionDeclaration(fn_decl) => {
                let sp = fn_decl.span();
                let text = self.slice(sp.start, sp.end).to_string();
                if self.references_known_app(&text) {
                    if let Some(id) = &fn_decl.id {
                        self.mw_bindings.remove(id.name.as_str());
                    }
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        "Control-flow or dynamic Hono registration detected; routing via hybrid runtime fallback",
                        Some((sp.start, sp.end)),
                    ));
                    self.dynamic_stmts.push(text);
                } else {
                    let idx = self.passthrough_stmts.len();
                    self.passthrough_stmts.push(text);
                    if !fn_decl.generator {
                        if let Some(id) = &fn_decl.id {
                            let name = id.name.to_string();
                            if self.mw_bindings.contains_key(&name) {
                                self.prunable_inlined_stmts.push((name, idx));
                            }
                        }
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

        // Case 0: `const factory = createFactory(...)` / `const factory = new Factory(...)`
        if !is_exported
            && var_decl.kind == VariableDeclarationKind::Const
            && let Some(factory_init) = self.try_match_factory_init(init)
        {
            self.factories.insert(var_name.clone(), factory_init);
            let sp = var_decl.span();
            let idx = self.passthrough_stmts.len();
            self.passthrough_stmts
                .push(self.slice(sp.start, sp.end).to_string());
            self.prunable_var_stmts.push((var_name, idx));
            return true;
        }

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
        // `const app = factory.createApp().get(...)`,
        // or `const app = new Hono().get(...).post(...)` (Hono RPC chaining idiom)
        if let Expression::CallExpression(call) = init {
            if let Some((strict, init_fn, steps)) =
                self.unwind_call_chain_from_factory_create_app(call)
            {
                let saved_order = self.order_counter;
                let saved_handler = self.handler_counter;
                let saved_diags = self.diagnostics.len();
                let saved_dyn = self.dynamic_stmts.len();
                let saved_consumed = self.consumed_import_indices.clone();
                self.apps
                    .insert(var_name.clone(), AppState::new(var_name.clone(), strict));
                let init_ok = init_fn
                    .map(|fn_expr| self.apply_factory_init_fn(&var_name, fn_expr))
                    .unwrap_or(true);
                if init_ok {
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
                    if !prefix.is_empty()
                        && let Some(app_state) = self.apps.get_mut(&var_name)
                    {
                        app_state.base_path = prefix;
                    }
                    if is_exported {
                        self.exported_apps
                            .insert(var_name.clone(), var_name.clone());
                        self.exported_app = Some((var_name.clone(), ExportKind::Named(var_name)));
                    }
                    return true;
                } else {
                    self.apps.remove(&var_name);
                    self.order_counter = saved_order;
                    self.handler_counter = saved_handler;
                    self.diagnostics.truncate(saved_diags);
                    self.dynamic_stmts.truncate(saved_dyn);
                    self.consumed_import_indices = saved_consumed;
                }
            }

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
                        if !prefix.is_empty() {
                            if let Some(app_state) = self.apps.get_mut(&var_name) {
                                app_state.base_path = prefix;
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

        // Case 3: `const mw = createMiddleware(fn)` / `defineMiddleware(fn)` / `factory.createMiddleware(fn)`
        // and `const handlers = factory.createHandlers(h1, h2, ...)`
        if !is_exported && var_decl.kind == VariableDeclarationKind::Const {
            let unwrapped = self.unwrap_mw_identity_expr(init);
            if unwrapped.span() != strip_parens(init).span() {
                let unwrapped_js = self.resolve_handler_js(init);
                self.mw_bindings
                    .insert(var_name.clone(), unwrapped_js.clone());
                let idx = self.passthrough_stmts.len();
                self.passthrough_stmts
                    .push(format!("const {var_name} = {unwrapped_js};"));
                self.prunable_var_stmts.push((var_name, idx));
                return true;
            }

            if let Some(form2) = self.try_extract_define_handler_form2(init) {
                let isp = init.span();
                let orig_js = self.slice(isp.start, isp.end).trim().to_string();
                self.form2_bindings.insert(var_name.clone(), (orig_js, form2));
                let idx = self.passthrough_stmts.len();
                let sp = var_decl.span();
                self.passthrough_stmts
                    .push(self.slice(sp.start, sp.end).to_string());
                self.prunable_var_stmts.push((var_name, idx));
                return true;
            }

            if let Some(chain) = self.try_extract_handler_chain(init) {
                self.handler_chain_bindings
                    .insert(var_name.clone(), chain.clone());
                let idx = self.passthrough_stmts.len();
                let sp = var_decl.span();
                self.passthrough_stmts
                    .push(self.slice(sp.start, sp.end).to_string());
                self.prunable_var_stmts.push((var_name, idx));
                return true;
            }

            if let Some(items) = self.try_extract_factory_create_handlers(init) {
                self.handler_list_bindings
                    .insert(var_name.clone(), items.clone());
                let idx = self.passthrough_stmts.len();
                self.passthrough_stmts
                    .push(format!("const {var_name} = [{}];", items.join(", ")));
                self.prunable_var_stmts.push((var_name, idx));
                return true;
            }
        }

        // Case 4: Top-level `const` bound to a function literal or pure Hono middleware/combine
        // factory call (exported bindings stay in `passthrough_stmts` and are never pruned).
        if var_decl.kind == VariableDeclarationKind::Const {
            let stripped = strip_parens(init);
            let bound_js = match stripped {
                Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => {
                    let sp = stripped.span();
                    Some(self.slice(sp.start, sp.end).trim().to_string())
                }
                Expression::CallExpression(call) if self.is_pure_mw_factory_call(call) => {
                    Some(self.resolve_handler_js(stripped))
                }
                _ => None,
            };
            if let Some(js) = bound_js {
                self.mw_bindings.insert(var_name.clone(), js);
                if !is_exported {
                    let idx = self.passthrough_stmts.len();
                    let sp = var_decl.span();
                    self.passthrough_stmts
                        .push(self.slice(sp.start, sp.end).to_string());
                    self.prunable_inlined_stmts.push((var_name, idx));
                    return true;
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
                    base_path: if prefix.is_empty() { "/".to_string() } else { prefix.to_string() },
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
                                        base_path: if prefix.is_empty() { "/".to_string() } else { prefix.to_string() },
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
                                base_path: if prefix.is_empty() { "/".to_string() } else { prefix.to_string() },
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
                if let Some(mut sub_state) = self.apps.get(&sub_name).cloned() {
                    let mut sub_errors = sub_state.sub_on_errors;
                    if let Some(sub_oe) = sub_state.on_error.take() {
                        let oe_id = sub_oe.id.clone();
                        sub_errors.push(sub_oe);
                        for mw in &mut sub_state.middlewares {
                            let mut wrapped = Vec::with_capacity(mw.handlers.len());
                            for h in mw.handlers.drain(..) {
                                let w_code =
                                    format!("__pyris_wrap_err(({}), {oe_id})", h.js_code);
                                wrapped.push(self.alloc_handler_js(w_code));
                            }
                            mw.handlers = wrapped;
                        }
                        for r in &mut sub_state.routes {
                            let mut wrapped = Vec::with_capacity(r.handlers.len());
                            for h in r.handlers.drain(..) {
                                let w_code =
                                    format!("__pyris_wrap_err(({}), {oe_id})", h.js_code);
                                wrapped.push(self.alloc_handler_js(w_code));
                            }
                            r.handlers = wrapped;
                        }
                    }
                    let mut merged_mws = Vec::new();
                    for mw in sub_state.middlewares {
                        let joined = join_paths(&combined_prefix, &mw.path.raw);
                        let merged_bp = if mw.base_path == "/" {
                            if combined_prefix.is_empty() { "/".to_string() } else { combined_prefix.clone() }
                        } else {
                            join_paths(&combined_prefix, &mw.base_path)
                        };
                        if let Ok(parsed) = parse_path(&joined) {
                            merged_mws.push(MiddlewareEntry {
                                order: self.next_order(),
                                path: parsed,
                                base_path: merged_bp,
                                except_paths: mw.except_paths,
                                handlers: mw.handlers,
                            });
                        }
                    }
                    let mut merged_routes = Vec::new();
                    for r in sub_state.routes {
                        let joined = join_paths(&combined_prefix, &r.path.raw);
                        let merged_bp = if r.base_path == "/" {
                            if combined_prefix.is_empty() { "/".to_string() } else { combined_prefix.clone() }
                        } else {
                            join_paths(&combined_prefix, &r.base_path)
                        };
                        if let Ok(parsed) = parse_path(&joined) {
                            merged_routes.push(RouteEntry {
                                order: self.next_order(),
                                method: r.method,
                                path: parsed,
                                base_path: merged_bp,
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
                        for se in sub_errors {
                            if !app.sub_on_errors.iter().any(|e| e.id == se.id) {
                                app.sub_on_errors.push(se);
                            }
                        }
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
                    form2: None,
                };
                if let Ok(exact_path) = parse_path(&normalized) {
                    let order = self.next_order();
                    if let Some(app) = self.apps.get_mut(root_app) {
                        app.routes.push(RouteEntry {
                            order,
                            method: HttpMethod::All,
                            path: exact_path,
                            base_path: if prefix.is_empty() { "/".to_string() } else { prefix.to_string() },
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
                            base_path: if prefix.is_empty() { "/".to_string() } else { prefix.to_string() },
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
            match arg {
                Argument::SpreadElement(spread) => {
                    if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                        if let Some(items) = self.handler_list_bindings.get(id.name.as_str()).cloned()
                        {
                            for js_code in items {
                                out.push(self.alloc_handler_js(js_code));
                            }
                            continue;
                        }
                    }
                    if let Some(items) = self.try_extract_factory_create_handlers(&spread.argument) {
                        for js_code in items {
                            out.push(self.alloc_handler_js(js_code));
                        }
                        continue;
                    }
                    let sp = spread.span();
                    self.diagnostics.push(Diagnostic::warning(
                        "W001",
                        "Dynamic spread argument in route/middleware handler list cannot be statically resolved",
                        Some((sp.start, sp.end)),
                    ));
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        if let Expression::Identifier(id) = strip_parens(expr) {
                            if let Some((orig_js, form2)) =
                                self.form2_bindings.get(id.name.as_str()).cloned()
                            {
                                out.push(self.alloc_handler_form2(orig_js, form2));
                                continue;
                            }
                        }
                        if let Some(form2) = self.try_extract_define_handler_form2(expr) {
                            let sp = expr.span();
                            let orig_js = self.slice(sp.start, sp.end).trim().to_string();
                            out.push(self.alloc_handler_form2(orig_js, form2));
                            continue;
                        }
                        for js_code in self.resolve_handler_chain_js(expr) {
                            out.push(self.alloc_handler_js(js_code));
                        }
                    }
                }
            }
        }
        out
    }

    fn unwind_call_chain_from_factory_create_app(
        &self,
        call: &'a CallExpression<'a>,
    ) -> Option<(bool, Option<FactoryInitFn<'a>>, Vec<ChainStep<'a>>)> {
        if let Some((strict, init_fn)) = self.try_match_factory_create_app(call) {
            return Some((strict, init_fn, Vec::new()));
        }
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
                Expression::CallExpression(inner_call) => {
                    if let Some((strict, init_fn)) = self.try_match_factory_create_app(inner_call) {
                        steps.reverse();
                        return Some((strict, init_fn, steps));
                    }
                    current = inner_call;
                }
                _ => return None,
            }
        }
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

        // Collect all handler & dynamic code once for dead-binding and external-import pruning.
        let mut handler_and_dyn_code = String::new();
        if !self.prunable_var_stmts.is_empty()
            || !self.prunable_inlined_stmts.is_empty()
            || !self.prunable_external_imports.is_empty()
        {
            for s in &self.dynamic_stmts {
                handler_and_dyn_code.push_str(s);
                handler_and_dyn_code.push('\n');
            }
            for r in &state.routes {
                for h in &r.handlers {
                    handler_and_dyn_code.push_str(&h.js_code);
                    handler_and_dyn_code.push('\n');
                }
            }
            for mw in &state.middlewares {
                for h in &mw.handlers {
                    handler_and_dyn_code.push_str(&h.js_code);
                    handler_and_dyn_code.push('\n');
                }
            }
            if let Some(nf) = &state.not_found {
                handler_and_dyn_code.push_str(&nf.js_code);
                handler_and_dyn_code.push('\n');
            }
            if let Some(oe) = &state.on_error {
                handler_and_dyn_code.push_str(&oe.js_code);
                handler_and_dyn_code.push('\n');
            }
            for se in &state.sub_on_errors {
                handler_and_dyn_code.push_str(&se.js_code);
                handler_and_dyn_code.push('\n');
            }
        }

        // Prune dead `const factory = createFactory()`, `const mw = createMiddleware(...)`,
        // `const h = defineHandler(...)`, `const handlers = factory.createHandlers(...)`,
        // and substituted top-level `const` / `function` handler/middleware bindings that are
        // no longer referenced after AOT unwrapping/expansion.
        let mut dropped_stmt_indices = HashSet::<usize>::new();
        let used_bindings = self.used_mw_bindings.borrow();
        let mut all_prunable: Vec<(&str, usize)> = self
            .prunable_var_stmts
            .iter()
            .map(|(n, i)| (n.as_str(), *i))
            .collect();
        for (n, i) in &self.prunable_inlined_stmts {
            if used_bindings.contains(n) {
                all_prunable.push((n.as_str(), *i));
            }
        }
        if !all_prunable.is_empty() {
            loop {
                let mut changed = false;
                for &(var_name, stmt_idx) in &all_prunable {
                    if dropped_stmt_indices.contains(&stmt_idx) {
                        continue;
                    }
                    let used_in_handlers =
                        crate::jsx_aot::contains_ident(&handler_and_dyn_code, var_name);
                    let used_in_other_stmts =
                        self.passthrough_stmts.iter().enumerate().any(|(i, s)| {
                            i != stmt_idx
                                && !dropped_stmt_indices.contains(&i)
                                && crate::jsx_aot::contains_ident(s, var_name)
                        });
                    if !used_in_handlers && !used_in_other_stmts {
                        dropped_stmt_indices.insert(stmt_idx);
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
        }
        drop(used_bindings);
        let passthrough_stmts: Vec<String> = self
            .passthrough_stmts
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| !dropped_stmt_indices.contains(idx))
            .map(|(_, s)| s)
            .collect();

        // Prune relative imports whose specifiers were all inlined from `ExternalBindings`
        // and are no longer referenced anywhere in the remaining code.
        for (imp_idx, locals) in &self.prunable_external_imports {
            let still_used = locals.iter().any(|name| {
                crate::jsx_aot::contains_ident(&handler_and_dyn_code, name)
                    || passthrough_stmts
                        .iter()
                        .any(|s| crate::jsx_aot::contains_ident(s, name))
            });
            if !still_used {
                self.consumed_import_indices.insert(*imp_idx);
            }
        }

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
        app.sub_on_errors = state.sub_on_errors;
        app.passthrough_imports = passthrough_imports;
        app.passthrough_stmts = passthrough_stmts;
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

/// Unwind `<root>.a(...).b(...)` into `(root_expr, [a_call, b_call])` in execution order.
fn unwind_call_chain_root<'a>(
    call: &'a CallExpression<'a>,
) -> Option<(&'a Expression<'a>, Vec<ChainStep<'a>>)> {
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
            Expression::CallExpression(inner_call) => {
                current = inner_call;
            }
            root => {
                steps.reverse();
                return Some((root, steps));
            }
        }
    }
}

/// Unwind `new Hono().get(...).post(...)` into `(new_expr, [get_call, post_call])` in execution order.
fn unwind_call_chain_from_new<'a>(
    call: &'a CallExpression<'a>,
) -> Option<(&'a oxc_ast::ast::NewExpression<'a>, Vec<ChainStep<'a>>)> {
    let (Expression::NewExpression(new_expr), steps) = unwind_call_chain_root(call)? else {
        return None;
    };
    Some((new_expr, steps))
}

/// Unwind `app.get(...).post(...)` into `("app", [get_call, post_call])` in execution order.
fn unwind_call_chain<'a>(call: &'a CallExpression<'a>) -> Option<(String, Vec<ChainStep<'a>>)> {
    let (Expression::Identifier(id), steps) = unwind_call_chain_root(call)? else {
        return None;
    };
    Some((id.name.to_string(), steps))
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

fn strip_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn is_undefined_expr(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::Void,
        _ => false,
    }
}

fn extract_factory_init<'a>(args: &'a [Argument<'a>]) -> Option<FactoryInit<'a>> {
    if args.is_empty() {
        return Some(FactoryInit {
            default_strict: None,
            init_fn: None,
        });
    }
    if args.len() > 1 {
        return None;
    }
    let expr = args[0].as_expression()?;
    if is_undefined_expr(expr) {
        return Some(FactoryInit {
            default_strict: None,
            init_fn: None,
        });
    }
    let Expression::ObjectExpression(obj) = strip_parens(expr) else {
        return None;
    };
    let mut default_strict = None;
    let mut init_fn = None;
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
                        if is_undefined_expr(&p.value) {
                            continue;
                        }
                        let Expression::ObjectExpression(inner) = strip_parens(&p.value) else {
                            return None;
                        };
                        for inner_prop in &inner.properties {
                            let ObjectPropertyKind::ObjectProperty(ip) = inner_prop else {
                                return None;
                            };
                            let ikey = match &ip.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                _ => return None,
                            };
                            if ikey != "strict" {
                                return None;
                            }
                            if let Expression::BooleanLiteral(b) = strip_parens(&ip.value) {
                                default_strict = Some(b.value);
                            } else {
                                return None;
                            }
                        }
                    }
                    "initApp" => {
                        if is_undefined_expr(&p.value) {
                            init_fn = None;
                        } else {
                            init_fn = Some(FactoryInitFn::Expr(&p.value));
                        }
                    }
                    _ => return None,
                }
            }
            ObjectPropertyKind::MethodProperty(m) => {
                if m.kind != ObjectMethodKind::Method {
                    return None;
                }
                let key = match &m.key {
                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                    PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                        s.value.as_str()?
                    }
                    _ => return None,
                };
                if key != "initApp" {
                    return None;
                }
                init_fn = Some(FactoryInitFn::Func(&m.value));
            }
            ObjectPropertyKind::SpreadProperty(_) => return None,
        }
    }
    Some(FactoryInit {
        default_strict,
        init_fn,
    })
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
    analyze_source_with_external(
        source,
        filename,
        handler_prefix,
        target_export,
        &ExternalBindings::default(),
    )
}

/// Analyze a module with pre-resolved relative-imported factory/middleware/handler bindings.
pub fn analyze_source_with_external(
    source: &str,
    filename: &str,
    handler_prefix: &str,
    target_export: Option<&ImportedName>,
    external: &ExternalBindings,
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
    analyzer.seed_external_bindings(external);
    analyzer.analyze_program(&parsed.program.body);
    analyzer.finish(target_export)
}

pub(crate) fn is_known_pure_mw_pkg(pkg: &str) -> bool {
    matches!(
        pkg,
        "hono/combine"
            | "hono/cors"
            | "hono/powered-by"
            | "hono/secure-headers"
            | "hono/etag"
            | "hono/bearer-auth"
            | "hono/basic-auth"
            | "hono/csrf"
            | "hono/body-limit"
            | "hono/request-id"
            | "hono/cache"
            | "hono/compress"
            | "hono/pretty-json"
            | "hono/trailing-slash"
            | "hono/method-override"
            | "hono/language"
            | "hono/timing"
            | "hono/logger"
            | "hono/jwt"
            | "hono/ssg"
            | "hono/validator"
            | "hono/timeout"
            | "hono/ip-restriction"
            | "hono/context-storage"
            | "@hono/zod-validator"
    )
}

/// Conservative check whether identifier `name` appears as an assignment or update target
/// anywhere in `source` (used to keep mutable top-level `function` declarations sound).
pub(crate) fn has_reassignment(source: &str, name: &str) -> bool {
    let bytes = source.as_bytes();
    let nbytes = name.as_bytes();
    let nlen = nbytes.len();
    if nlen == 0 || bytes.len() < nlen {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let mut i = 0;
    while i + nlen <= bytes.len() {
        if &bytes[i..i + nlen] == nbytes {
            let prev_ok = i == 0 || !is_ident(bytes[i - 1]);
            let next_ok = i + nlen == bytes.len() || !is_ident(bytes[i + nlen]);
            if prev_ok && next_ok {
                // Prefix ++ / --
                let mut p = i;
                while p > 0 && bytes[p - 1].is_ascii_whitespace() {
                    p -= 1;
                }
                if p >= 2 && (&bytes[p - 2..p] == b"++" || &bytes[p - 2..p] == b"--") {
                    return true;
                }
                // Suffix assignment or ++ / --
                let mut q = i + nlen;
                while q < bytes.len() && bytes[q].is_ascii_whitespace() {
                    q += 1;
                }
                let rest = &bytes[q..];
                if rest.starts_with(b"++") || rest.starts_with(b"--") {
                    return true;
                }
                if rest.starts_with(b"=") && !rest.starts_with(b"==") && !rest.starts_with(b"=>") {
                    return true;
                }
                for op in [
                    &b"+="[..],
                    b"-=",
                    b"*=",
                    b"/=",
                    b"%=",
                    b"&=",
                    b"|=",
                    b"^=",
                    b"&&=",
                    b"||=",
                    b"??=",
                    b"<<=",
                    b">>=",
                    b"**=",
                    b">>>=",
                ] {
                    if rest.starts_with(op) {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}
