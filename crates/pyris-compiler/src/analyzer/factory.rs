//! `createFactory` / `new Factory` option extraction and `initApp` static replay.

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrowFunctionBody, BindingPattern, CallExpression, Expression, Function,
    ObjectMethodKind, ObjectPropertyKind, PropertyKey, Statement,
};
use oxc_parser::Parser;
use oxc_span::SourceType;

use super::{
    is_undefined_expr, strip_parens, Analyzer, AppState, ChainStep, FactoryInit, FactoryInitFn,
};

impl<'a> Analyzer<'a> {
    pub(super) fn try_match_factory_init(&self, expr: &'a Expression<'a>) -> Option<FactoryInit<'a>> {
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

    pub(super) fn is_tracked_factory_expr(&self, expr: &'a Expression<'a>) -> bool {
        match strip_parens(expr) {
            Expression::Identifier(id) => self.factories.contains_key(id.name.as_str()),
            other => self.try_match_factory_init(other).is_some(),
        }
    }

    pub(super) fn try_match_factory_create_app(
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

    pub(super) fn apply_factory_init_fn(
        &mut self,
        var_name: &str,
        init_fn: FactoryInitFn<'a>,
    ) -> bool {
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

    pub(super) fn unwind_call_chain_from_factory_create_app(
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
}

pub(super) fn extract_factory_init<'a>(args: &'a [Argument<'a>]) -> Option<FactoryInit<'a>> {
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

pub(super) fn extract_strict_option(args: &[Argument<'_>]) -> Option<bool> {
    let Expression::ObjectExpression(obj) = args.first()?.as_expression()? else {
        return None;
    };
    for prop in &obj.properties {
        if let ObjectPropertyKind::ObjectProperty(p) = prop {
            let key_matches = match &p.key {
                PropertyKey::StaticIdentifier(id) => id.name.as_str() == "strict",
                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                    s.value.as_str() == Some("strict")
                }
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
