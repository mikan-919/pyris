//! Handler, middleware, `hono/combine`, and pure official factory binding resolution.

use oxc_ast::ast::{Argument, CallExpression, Expression, ObjectPropertyKind};
use oxc_span::GetSpan;

use crate::handler_helpers::{
    adapt_define_handler_final, adapt_define_handler_form2_final,
    extract_define_handler_form2_options,
};
use crate::ir::DefineHandlerForm2;

use super::{is_undefined_expr, strip_parens, Analyzer};

impl<'a> Analyzer<'a> {
    pub(super) fn unwrap_mw_identity_expr(&self, expr: &'a Expression<'a>) -> &'a Expression<'a> {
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

    pub(super) fn resolve_handler_js(&self, expr: &'a Expression<'a>) -> String {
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

    pub(super) fn is_pure_mw_factory_call(&self, call: &'a CallExpression<'a>) -> bool {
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

    pub(super) fn resolve_handler_chain_js(&self, expr: &'a Expression<'a>) -> Vec<String> {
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

    pub(super) fn try_extract_define_handler_form2(
        &self,
        expr: &'a Expression<'a>,
    ) -> Option<DefineHandlerForm2> {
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

    pub(super) fn try_extract_handler_chain(&self, expr: &'a Expression<'a>) -> Option<Vec<String>> {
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

    pub(super) fn try_extract_factory_create_handlers(
        &self,
        expr: &'a Expression<'a>,
    ) -> Option<Vec<String>> {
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
