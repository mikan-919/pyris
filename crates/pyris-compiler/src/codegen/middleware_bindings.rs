//! Official Hono middleware binding discovery, top-level constant resolution,
//! and prunable import detection.

use std::collections::HashSet;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::AppIR;
use crate::jsx_aot;

#[derive(Default)]
pub(super) struct OfficialMwBindings {
    pub(super) powered_by: HashSet<String>,
    pub(super) secure_headers: HashSet<String>,
    pub(super) secure_headers_nonce: HashSet<String>,
    pub(super) cors: HashSet<String>,
    pub(super) bearer_auth: HashSet<String>,
    pub(super) basic_auth: HashSet<String>,
    pub(super) zod_validator: HashSet<String>,
    pub(super) hono_validator: HashSet<String>,
    pub(super) csrf: HashSet<String>,
    pub(super) request_id: HashSet<String>,
    pub(super) trim_trailing_slash: HashSet<String>,
    pub(super) append_trailing_slash: HashSet<String>,
    pub(super) body_limit: HashSet<String>,
    pub(super) logger: HashSet<String>,
    pub(super) timeout: HashSet<String>,
    pub(super) timing: HashSet<String>,
    pub(super) timing_start: HashSet<String>,
    pub(super) timing_end: HashSet<String>,
    pub(super) timing_set: HashSet<String>,
    pub(super) timing_wrap: HashSet<String>,
    pub(super) etag: HashSet<String>,
    pub(super) compress: HashSet<String>,
    pub(super) jwt: HashSet<String>,
    pub(super) jwk: HashSet<String>,
    pub(super) pretty_json: HashSet<String>,
    pub(super) language_detector: HashSet<String>,
    pub(super) method_not_allowed: HashSet<String>,
    pub(super) ip_restriction: HashSet<String>,
    pub(super) combine_every: HashSet<String>,
    pub(super) combine_except: HashSet<String>,
    pub(super) combine_some: HashSet<String>,
    pub(super) method_override: HashSet<String>,
    pub(super) cache: HashSet<String>,
    pub(super) mount: HashSet<String>,
    pub(super) handler_mw_paths: std::collections::HashMap<String, String>,
    pub(super) handler_route_meta: std::collections::HashMap<String, (String, String, String)>,
    pub(super) has_combine_except_paths: bool,
    pub(super) app_name: String,
    pub(super) cookie_get: HashSet<String>,
    pub(super) cookie_set: HashSet<String>,
    pub(super) cookie_delete: HashSet<String>,
    pub(super) cookie_get_signed: HashSet<String>,
    pub(super) cookie_set_signed: HashSet<String>,
    pub(super) accepts: HashSet<String>,
    pub(super) route_path_fn: HashSet<String>,
    pub(super) base_route_path_fn: HashSet<String>,
    pub(super) base_path_fn: HashSet<String>,
    pub(super) matched_routes_fn: HashSet<String>,
    pub(super) stream_fn: HashSet<String>,
    pub(super) stream_text_fn: HashSet<String>,
    pub(super) stream_sse_fn: HashSet<String>,
    pub(super) adapter_env_fn: HashSet<String>,
    pub(super) adapter_runtime_key_fn: HashSet<String>,
    pub(super) proxy_fn: HashSet<String>,
    pub(super) ssg_params: HashSet<String>,
    pub(super) disable_ssg: HashSet<String>,
    pub(super) only_ssg: HashSet<String>,
    pub(super) is_ssg_context: HashSet<String>,
    pub(super) has_custom_not_found: bool,
    pub(super) inlined_not_found: Option<super::inliner_types::InlineResponse>,
    pub(super) has_on_error: bool,
    pub(super) http_exception: HashSet<String>,
    pub(super) http_exception_class: Option<String>,
    pub(super) schema_defs: std::collections::HashMap<String, String>,
    pub(super) const_strings: std::collections::HashMap<String, String>,
    pub(super) const_nums: std::collections::HashMap<String, u64>,
    pub(super) const_str_arrays: std::collections::HashMap<String, Vec<String>>,
    pub(super) form2_handlers: std::collections::HashMap<String, crate::ir::DefineHandlerForm2>,
}

impl OfficialMwBindings {
    /// Resolve a string literal, static template literal, or top-level immutable `const`
    /// string identifier (recursively unwrapping parens and TS `as`/`satisfies`).
    pub(super) fn resolve_const_str<'a>(
        &'a self,
        expr: &'a oxc_ast::ast::Expression<'_>,
    ) -> Option<&'a str> {
        use oxc_ast::ast::Expression;
        match expr {
            Expression::StringLiteral(s) => s.value.as_str(),
            Expression::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => {
                t.quasis[0].value.cooked.as_ref().and_then(|c| c.as_str())
            }
            Expression::Identifier(id) => self.const_strings.get(id.name.as_str()).map(|s| s.as_str()),
            Expression::ParenthesizedExpression(p) => self.resolve_const_str(&p.expression),
            Expression::TSAsExpression(t) => self.resolve_const_str(&t.expression),
            Expression::TSSatisfiesExpression(t) => self.resolve_const_str(&t.expression),
            _ => None,
        }
    }

    /// Resolve a non-negative integer literal, constant arithmetic expression, or top-level
    /// immutable `const` numeric identifier (recursively unwrapping parens and TS `as`/`satisfies`).
    pub(super) fn resolve_const_u64(&self, expr: &oxc_ast::ast::Expression<'_>) -> Option<u64> {
        use oxc_ast::ast::{BinaryOperator, Expression};
        match expr {
            Expression::NumericLiteral(n) => {
                if n.value >= 0.0 && n.value.fract() == 0.0 && n.value <= (u64::MAX as f64) {
                    Some(n.value as u64)
                } else {
                    None
                }
            }
            Expression::Identifier(id) => self.const_nums.get(id.name.as_str()).copied(),
            Expression::ParenthesizedExpression(p) => self.resolve_const_u64(&p.expression),
            Expression::TSAsExpression(t) => self.resolve_const_u64(&t.expression),
            Expression::TSSatisfiesExpression(t) => self.resolve_const_u64(&t.expression),
            Expression::BinaryExpression(b) => {
                let l = self.resolve_const_u64(&b.left)?;
                let r = self.resolve_const_u64(&b.right)?;
                match b.operator {
                    BinaryOperator::Multiplication => l.checked_mul(r),
                    BinaryOperator::Addition => l.checked_add(r),
                    BinaryOperator::Subtraction => l.checked_sub(r),
                    BinaryOperator::Division if r != 0 && l % r == 0 => Some(l / r),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Resolve a string-array literal (whose elements are constant strings) or an unmutated
    /// top-level immutable `const` string-array identifier.
    pub(super) fn resolve_const_str_array(
        &self,
        expr: &oxc_ast::ast::Expression<'_>,
    ) -> Option<Vec<String>> {
        use oxc_ast::ast::Expression;
        match expr {
            Expression::ArrayExpression(arr) => {
                let mut list = Vec::with_capacity(arr.elements.len());
                for el in &arr.elements {
                    let v = self.resolve_const_str(el.as_expression()?)?;
                    list.push(v.to_string());
                }
                Some(list)
            }
            Expression::Identifier(id) => self.const_str_arrays.get(id.name.as_str()).cloned(),
            Expression::ParenthesizedExpression(p) => self.resolve_const_str_array(&p.expression),
            Expression::TSAsExpression(t) => self.resolve_const_str_array(&t.expression),
            Expression::TSSatisfiesExpression(t) => self.resolve_const_str_array(&t.expression),
            _ => None,
        }
    }
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Conservative syntactic check for in-place JS array mutation on `name`
/// (e.g. `ARR.push(...)`, `ARR.splice(...)`, `ARR[0] = ...`, `ARR.length = ...`).
pub(crate) fn source_mutates_const_array(src: &str, name: &str) -> bool {
    const MUT_METHODS: &[&str] = &[
        "push",
        "pop",
        "splice",
        "shift",
        "unshift",
        "sort",
        "reverse",
        "fill",
        "copyWithin",
    ];
    let bytes = src.as_bytes();
    let nlen = name.len();
    let mut start = 0;
    while let Some(rel) = src[start..].find(name) {
        let pos = start + rel;
        let end = pos + nlen;
        let prev_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
        let next_ok = end == bytes.len() || !is_ident_char(bytes[end]);
        if prev_ok && next_ok {
            let after = src[end..].trim_start();
            if let Some(rest) = after.strip_prefix('.') {
                let rest = rest.trim_start();
                for m in MUT_METHODS {
                    if let Some(after_m) = rest.strip_prefix(m) {
                        if after_m.is_empty() || !is_ident_char(after_m.as_bytes()[0]) {
                            return true;
                        }
                    }
                }
                if let Some(after_len) = rest.strip_prefix("length") {
                    let after_len = after_len.trim_start();
                    if after_len.starts_with('=') && !after_len.starts_with("==") {
                        return true;
                    }
                    if after_len.starts_with("++") || after_len.starts_with("--") {
                        return true;
                    }
                }
            } else if after.starts_with('[') {
                // Any indexed access followed by `=` (not `==`), `++`, `--`, or preceded by `delete`
                if let Some(close) = after.find(']') {
                    let after_idx = after[close + 1..].trim_start();
                    if (after_idx.starts_with('=') && !after_idx.starts_with("=="))
                        || after_idx.starts_with("++")
                        || after_idx.starts_with("--")
                    {
                        return true;
                    }
                }
                let before = src[..pos].trim_end();
                if before.ends_with("delete") {
                    return true;
                }
            }
        }
        start = end;
    }
    false
}

pub(super) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(super) fn is_prunable_official_mw_import(import_stmt: &str, active_code: &str) -> bool {
    use oxc_ast::ast::{ImportDeclarationSpecifier, Statement};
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
    if !matches!(
        src,
        "hono/powered-by"
            | "hono/secure-headers"
            | "hono/cors"
            | "hono/bearer-auth"
            | "hono/basic-auth"
            | "hono/cookie"
            | "hono/http-exception"
            | "hono/csrf"
            | "hono/request-id"
            | "hono/trailing-slash"
            | "hono/body-limit"
            | "hono/logger"
            | "hono/timeout"
            | "hono/timing"
            | "hono/etag"
            | "hono/compress"
            | "hono/jwt"
            | "hono/jwk"
            | "hono/pretty-json"
            | "hono/language"
            | "hono/method-not-allowed"
            | "hono/ip-restriction"
            | "hono/combine"
            | "hono/method-override"
            | "hono/cache"
            | "hono/mount"
            | "hono/factory"
            | "hono/handler"
            | "hono/accepts"
            | "hono/route"
            | "hono/streaming"
            | "hono/adapter"
            | "hono/proxy"
            | "hono/ssg"
            | "hono/validator"
            | "@hono/zod-validator"
    ) {
        return false;
    }
    let Some(specifiers) = &decl.specifiers else {
        return false;
    };
    if specifiers.is_empty() {
        return false;
    }
    specifiers.iter().all(|spec| {
        let local = match spec {
            ImportDeclarationSpecifier::ImportSpecifier(s) => s.local.name.as_str(),
            ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => s.local.name.as_str(),
            ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => s.local.name.as_str(),
        };
        !jsx_aot::contains_ident(active_code, local)
    })
}

fn camel_to_kebab_csp(directive: &str) -> String {
    let bytes = directive.as_bytes();
    let mut out = String::with_capacity(directive.len() + 4);
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_uppercase() {
            let next_is_lower = bytes.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            let prev_is_upper = i > 0 && bytes[i - 1].is_ascii_uppercase();
            if i > 0 && (!prev_is_upper || next_is_lower) {
                out.push('-');
            }
            out.push((b + 32) as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

pub(super) enum CspValue {
    Static(String),
    Dynamic {
        expr: String,
        uses_nonce: bool,
        has_user_call: bool,
    },
}

fn push_csp_chunk(chunks: &mut Vec<String>, pending: &mut String) {
    if !pending.is_empty() {
        chunks.push(format!("{pending:?}"));
        pending.clear();
    }
}

fn is_nonce_ident(
    expr: &oxc_ast::ast::Expression<'_>,
    official: &OfficialMwBindings,
) -> bool {
    use oxc_ast::ast::Expression;
    match expr {
        Expression::Identifier(id) => official.secure_headers_nonce.contains(id.name.as_str()),
        Expression::ParenthesizedExpression(p) => is_nonce_ident(&p.expression, official),
        Expression::TSAsExpression(t) => is_nonce_ident(&t.expression, official),
        Expression::TSSatisfiesExpression(t) => is_nonce_ident(&t.expression, official),
        _ => false,
    }
}

fn push_csp_item<'a>(
    expr: &'a oxc_ast::ast::Expression<'a>,
    directive_key: &str,
    official: &OfficialMwBindings,
    nonce_var_expr: &str,
    wrapped: &str,
    chunks: &mut Vec<String>,
    pending: &mut String,
    uses_nonce: &mut bool,
    has_dynamic: &mut bool,
    has_user_call: &mut bool,
) -> bool {
    if is_nonce_ident(expr, official) {
        *uses_nonce = true;
        *has_dynamic = true;
        pending.push_str(" 'nonce-");
        push_csp_chunk(chunks, pending);
        chunks.push(nonce_var_expr.to_string());
        pending.push('\'');
        true
    } else if let Some(s) = official.resolve_const_str(expr) {
        pending.push(' ');
        pending.push_str(s);
        true
    } else {
        let dir_lit = format!("{directive_key:?}");
        if let Some(cb) = super::inliner_mw::rewrite_sync_mw_callback_fn_ctx_first(
            expr,
            &[&dir_lit],
            Some(official),
            wrapped,
        ) {
            *has_dynamic = true;
            *has_user_call |= cb.has_user_call;
            pending.push(' ');
            push_csp_chunk(chunks, pending);
            chunks.push(format!("({} ?? \"\")", cb.expr_js));
            true
        } else {
            false
        }
    }
}

pub(super) fn parse_csp_object<'a>(
    obj: &'a oxc_ast::ast::ObjectExpression<'a>,
    official: &OfficialMwBindings,
    nonce_var_expr: &str,
    wrapped: &str,
) -> Option<CspValue> {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, ObjectPropertyKind, PropertyKey};
    let mut chunks: Vec<String> = Vec::new();
    let mut pending = String::new();
    let mut uses_nonce = false;
    let mut has_dynamic = false;
    let mut has_user_call = false;
    for (idx, prop) in obj.properties.iter().enumerate() {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        if idx > 0 {
            pending.push_str("; ");
        }
        pending.push_str(&camel_to_kebab_csp(key));
        if let Expression::ArrayExpression(arr) = &p.value {
            for el in &arr.elements {
                let expr = match el {
                    ArrayExpressionElement::SpreadElement(_) | ArrayExpressionElement::Elision(_) => {
                        return None;
                    }
                    other => other.as_expression()?,
                };
                if !push_csp_item(
                    expr,
                    key,
                    official,
                    nonce_var_expr,
                    wrapped,
                    &mut chunks,
                    &mut pending,
                    &mut uses_nonce,
                    &mut has_dynamic,
                    &mut has_user_call,
                ) {
                    return None;
                }
            }
        } else if !push_csp_item(
            &p.value,
            key,
            official,
            nonce_var_expr,
            wrapped,
            &mut chunks,
            &mut pending,
            &mut uses_nonce,
            &mut has_dynamic,
            &mut has_user_call,
        ) {
            return None;
        }
    }
    if !has_dynamic {
        Some(CspValue::Static(pending))
    } else {
        push_csp_chunk(&mut chunks, &mut pending);
        Some(CspValue::Dynamic {
            expr: chunks.join(" + "),
            uses_nonce,
            has_user_call,
        })
    }
}

pub(super) fn collect_official_mw_bindings(app: &AppIR) -> OfficialMwBindings {
    use oxc_ast::ast::{ImportDeclarationSpecifier, ModuleExportName, Statement};

    let mut out = OfficialMwBindings {
        app_name: app.app_name.clone(),
        has_custom_not_found: app.not_found.is_some(),
        ..Default::default()
    };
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
                if src == "hono/powered-by" && imported == "poweredBy" {
                    out.powered_by.insert(local);
                } else if src == "hono/secure-headers" {
                    if imported == "secureHeaders" {
                        out.secure_headers.insert(local);
                    } else if imported == "NONCE" {
                        out.secure_headers_nonce.insert(local);
                    }
                } else if src == "hono/cors" && imported == "cors" {
                    out.cors.insert(local);
                } else if src == "hono/bearer-auth" && imported == "bearerAuth" {
                    out.bearer_auth.insert(local);
                } else if src == "hono/basic-auth"
                    && imported == "basicAuth"
                    && app.on_error.is_none()
                {
                    out.basic_auth.insert(local);
                } else if src == "@hono/zod-validator"
                    && imported == "zValidator"
                    && app.on_error.is_none()
                {
                    out.zod_validator.insert(local);
                } else if src == "hono/validator"
                    && imported == "validator"
                    && app.on_error.is_none()
                {
                    out.hono_validator.insert(local);
                } else if src == "hono/request-id" && imported == "requestId" {
                    out.request_id.insert(local);
                } else if src == "hono/trailing-slash" {
                    if imported == "trimTrailingSlash" {
                        out.trim_trailing_slash.insert(local);
                    } else if imported == "appendTrailingSlash" {
                        out.append_trailing_slash.insert(local);
                    }
                } else if src == "hono/body-limit"
                    && imported == "bodyLimit"
                    && app.on_error.is_none()
                {
                    out.body_limit.insert(local);
                } else if src == "hono/logger" && imported == "logger" {
                    out.logger.insert(local);
                } else if src == "hono/timeout"
                    && imported == "timeout"
                    && app.on_error.is_none()
                {
                    out.timeout.insert(local);
                } else if src == "hono/timing" {
                    match imported {
                        "timing" => {
                            out.timing.insert(local);
                        }
                        "startTime" => {
                            out.timing_start.insert(local);
                        }
                        "endTime" => {
                            out.timing_end.insert(local);
                        }
                        "setMetric" => {
                            out.timing_set.insert(local);
                        }
                        "wrapTime" => {
                            out.timing_wrap.insert(local);
                        }
                        _ => {}
                    }
                } else if src == "hono/etag" && imported == "etag" {
                    out.etag.insert(local);
                } else if src == "hono/compress" && imported == "compress" {
                    out.compress.insert(local);
                } else if src == "hono/jwt"
                    && imported == "jwt"
                    && app.on_error.is_none()
                {
                    out.jwt.insert(local);
                } else if src == "hono/jwk"
                    && imported == "jwk"
                    && app.on_error.is_none()
                {
                    out.jwk.insert(local);
                } else if src == "hono/pretty-json" && imported == "prettyJSON" {
                    out.pretty_json.insert(local);
                } else if src == "hono/language" && imported == "languageDetector" {
                    out.language_detector.insert(local);
                } else if src == "hono/method-not-allowed"
                    && imported == "methodNotAllowed"
                    && app.dynamic_stmts.is_empty()
                    && app.not_found.is_none()
                    && app.on_error.is_none()
                    && app.pending_route_imports.is_empty()
                {
                    out.method_not_allowed.insert(local);
                } else if src == "hono/ip-restriction"
                    && imported == "ipRestriction"
                    && app.on_error.is_none()
                {
                    out.ip_restriction.insert(local);
                } else if src == "hono/combine" {
                    if imported == "every" {
                        out.combine_every.insert(local);
                    } else if imported == "except" {
                        out.combine_except.insert(local);
                    } else if imported == "some" && app.on_error.is_none() {
                        out.combine_some.insert(local);
                    }
                } else if src == "hono/method-override"
                    && imported == "methodOverride"
                    && app.dynamic_stmts.is_empty()
                    && app.on_error.is_none()
                    && !app.app_name.is_empty()
                {
                    out.method_override.insert(local);
                } else if src == "hono/cache" && imported == "cache" {
                    out.cache.insert(local);
                } else if src == "hono/mount"
                    && imported == "mount"
                    && app.on_error.is_none()
                {
                    out.mount.insert(local);
                } else if src == "hono/csrf"
                    && imported == "csrf"
                    && app.on_error.is_none()
                {
                    out.csrf.insert(local);
                } else if src == "hono/http-exception" && imported == "HTTPException" {
                    if out.http_exception_class.is_none() {
                        out.http_exception_class = Some(local.clone());
                    }
                    if app.on_error.is_none() {
                        out.http_exception.insert(local);
                    }
                } else if src == "hono/cookie" {
                    if imported == "getCookie" {
                        out.cookie_get.insert(local);
                    } else if imported == "setCookie" {
                        out.cookie_set.insert(local);
                    } else if imported == "deleteCookie" {
                        out.cookie_delete.insert(local);
                    } else if imported == "getSignedCookie" {
                        out.cookie_get_signed.insert(local);
                    } else if imported == "setSignedCookie" {
                        out.cookie_set_signed.insert(local);
                    }
                } else if src == "hono/accepts" && imported == "accepts" {
                    out.accepts.insert(local);
                } else if src == "hono/route" {
                    match imported {
                        "routePath" => {
                            out.route_path_fn.insert(local);
                        }
                        "baseRoutePath" => {
                            out.base_route_path_fn.insert(local);
                        }
                        "basePath" => {
                            out.base_path_fn.insert(local);
                        }
                        "matchedRoutes" => {
                            out.matched_routes_fn.insert(local);
                        }
                        _ => {}
                    }
                } else if src == "hono/streaming" {
                    match imported {
                        "stream" => {
                            out.stream_fn.insert(local);
                        }
                        "streamText" => {
                            out.stream_text_fn.insert(local);
                        }
                        "streamSSE" => {
                            out.stream_sse_fn.insert(local);
                        }
                        _ => {}
                    }
                } else if src == "hono/adapter" {
                    if imported == "env" {
                        out.adapter_env_fn.insert(local);
                    } else if imported == "getRuntimeKey" {
                        out.adapter_runtime_key_fn.insert(local);
                    }
                } else if src == "hono/proxy" && imported == "proxy" {
                    out.proxy_fn.insert(local);
                } else if src == "hono/ssg" {
                    match imported {
                        "ssgParams" => {
                            out.ssg_params.insert(local);
                        }
                        "disableSSG" => {
                            out.disable_ssg.insert(local);
                        }
                        "onlySSG" => {
                            out.only_ssg.insert(local);
                        }
                        "isSSGContext" => {
                            out.is_ssg_context.insert(local);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    for mw in &app.middlewares {
        if !mw.except_paths.is_empty() {
            out.has_combine_except_paths = true;
        }
        for h in &mw.handlers {
            out.handler_mw_paths
                .insert(h.id.clone(), mw.path.raw.clone());
            out.handler_route_meta.insert(
                h.id.clone(),
                (mw.path.raw.clone(), "ALL".to_string(), mw.base_path.clone()),
            );
        }
    }
    for r in &app.routes {
        for h in &r.handlers {
            out.handler_route_meta.insert(
                h.id.clone(),
                (
                    r.path.raw.clone(),
                    r.method.as_str().to_string(),
                    r.base_path.clone(),
                ),
            );
        }
    }
    let mut ambiguous_consts: HashSet<String> = app.ambiguous_external_consts.clone();
    for (name, val) in &app.external_consts {
        if ambiguous_consts.contains(name) {
            continue;
        }
        match val {
            crate::ir::ExternalConstValue::Str(s) => {
                out.const_strings.insert(name.clone(), s.clone());
            }
            crate::ir::ExternalConstValue::U64(n) => {
                out.const_nums.insert(name.clone(), *n);
            }
            crate::ir::ExternalConstValue::StrArray(arr) => {
                out.const_str_arrays.insert(name.clone(), arr.clone());
            }
        }
    }
    for stmt_src in app
        .passthrough_stmts
        .iter()
        .chain(app.module_scopes.iter().flat_map(|s| s.stmts.iter()))
    {
        let normalized = stmt_src
            .trim_start()
            .strip_prefix("export ")
            .unwrap_or(stmt_src);
        let alloc = Allocator::default();
        let parsed = Parser::new(&alloc, normalized, SourceType::mjs()).parse();
        if !parsed.diagnostics.is_empty() {
            continue;
        }
        for st in &parsed.program.body {
            if let Statement::VariableDeclaration(vd) = st {
                let is_const = matches!(vd.kind, oxc_ast::ast::VariableDeclarationKind::Const);
                for d in &vd.declarations {
                    if let oxc_ast::ast::BindingPattern::BindingIdentifier(id) = &d.id {
                        let name = id.name.as_str();
                        if let Some(init) = &d.init {
                            let sp = init.span();
                            if let Some(expr_src) = normalized.get(sp.start as usize..sp.end as usize) {
                                out.schema_defs
                                    .insert(name.to_string(), expr_src.to_string());
                            }
                            if is_const && !ambiguous_consts.contains(name) {
                                if let Some(val) = out.resolve_const_str(init).map(|s| s.to_string()) {
                                    out.const_nums.remove(name);
                                    out.const_str_arrays.remove(name);
                                    if let Some(prev) = out.const_strings.get(name) {
                                        if prev != &val {
                                            out.const_strings.remove(name);
                                            ambiguous_consts.insert(name.to_string());
                                        }
                                    } else {
                                        out.const_strings.insert(name.to_string(), val);
                                    }
                                } else if let Some(val) = out.resolve_const_u64(init) {
                                    out.const_strings.remove(name);
                                    out.const_str_arrays.remove(name);
                                    if let Some(&prev) = out.const_nums.get(name) {
                                        if prev != val {
                                            out.const_nums.remove(name);
                                            ambiguous_consts.insert(name.to_string());
                                        }
                                    } else {
                                        out.const_nums.insert(name.to_string(), val);
                                    }
                                } else if let Some(val) = out.resolve_const_str_array(init) {
                                    out.const_strings.remove(name);
                                    out.const_nums.remove(name);
                                    if let Some(prev) = out.const_str_arrays.get(name) {
                                        if prev != &val {
                                            out.const_str_arrays.remove(name);
                                            ambiguous_consts.insert(name.to_string());
                                        }
                                    } else {
                                        out.const_str_arrays.insert(name.to_string(), val);
                                    }
                                } else {
                                    out.const_strings.remove(name);
                                    out.const_nums.remove(name);
                                    out.const_str_arrays.remove(name);
                                    ambiguous_consts.insert(name.to_string());
                                }
                            } else {
                                out.const_strings.remove(name);
                                out.const_nums.remove(name);
                                out.const_str_arrays.remove(name);
                                ambiguous_consts.insert(name.to_string());
                            }
                        } else {
                            out.const_strings.remove(name);
                            out.const_nums.remove(name);
                            out.const_str_arrays.remove(name);
                            ambiguous_consts.insert(name.to_string());
                        }
                    }
                }
            }
        }
    }
    // Evict any `const` string array whose contents are mutated in-place anywhere in the app.
    if !out.const_str_arrays.is_empty() {
        let mut mutated: Vec<String> = Vec::new();
        for name in out.const_str_arrays.keys() {
            let is_mut = app
                .passthrough_stmts
                .iter()
                .chain(app.module_scopes.iter().flat_map(|s| s.stmts.iter()))
                .chain(app.middlewares.iter().flat_map(|m| m.handlers.iter().map(|h| &h.js_code)))
                .chain(app.routes.iter().flat_map(|r| r.handlers.iter().map(|h| &h.js_code)))
                .chain(app.not_found.iter().map(|h| &h.js_code))
                .chain(app.on_error.iter().map(|h| &h.js_code))
                .any(|src| source_mutates_const_array(src, name));
            if is_mut {
                mutated.push(name.clone());
            }
        }
        for name in mutated {
            out.const_str_arrays.remove(&name);
        }
    }
    out.has_on_error = app.on_error.is_some();
    for route in &app.routes {
        for h in &route.handlers {
            if !h.js_code.starts_with("__pyris_wrap_err(") {
                if let Some(f2) = &h.form2 {
                    out.form2_handlers.insert(h.id.clone(), (**f2).clone());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::is_prunable_official_mw_import;

    #[test]
    fn non_single_or_malformed_import_is_never_pruned() {
        assert!(!is_prunable_official_mw_import(
            "import { poweredBy } from 'hono/powered-by'; const x = 1;",
            ""
        ));
        assert!(!is_prunable_official_mw_import(
            "import { broken from 'hono/powered-by';",
            ""
        ));
    }

    #[test]
    fn secure_headers_csp_nonce_fuses_zero_context_and_tree_shakes_helper() {
        let static_src = r#"
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
const app = new Hono();
app.use("*", secureHeaders({ contentSecurityPolicy: { defaultSrc: ["'self'"] } }));
app.get("/", (c) => c.text("ok"));
export default app;
"#;
        let static_out =
            crate::compile_source(static_src, "app.ts", &crate::CompileOptions::default())
                .expect("static csp compile");
        assert!(!static_out.code.contains("__PyrisContext"));
        assert!(!static_out.code.contains("__pyris_nonce"));
        assert!(!static_out.code.contains("hono/secure-headers"));

        let nonce_src = r#"
import { Hono } from "hono";
import { secureHeaders, NONCE } from "hono/secure-headers";
const app = new Hono();
app.use("*", secureHeaders({ contentSecurityPolicy: { scriptSrc: NONCE, styleSrc: ["'self'", NONCE] } }));
app.get("/", (c) => c.text(c.get("secureHeadersNonce")));
export default app;
"#;
        let nonce_out =
            crate::compile_source(nonce_src, "app.ts", &crate::CompileOptions::default())
                .expect("nonce csp compile");
        assert!(!nonce_out.code.contains("__PyrisContext"));
        assert!(nonce_out.code.contains("function __pyris_nonce()"));
        assert!(!nonce_out.code.contains("hono/secure-headers"));
    }

    #[test]
    fn secure_headers_csp_dynamic_callback_fuses_and_rejects_async() {
        let sync_src = r#"
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
const app = new Hono();
app.use("*", secureHeaders({
  contentSecurityPolicy: {
    scriptSrc: ["'self'", (c, d) => `https://${d}-${c.req.header("x-id") ?? "0"}.example.com`],
  },
}));
app.get("/", (c) => c.text("ok"));
export default app;
"#;
        let sync_out =
            crate::compile_source(sync_src, "app.ts", &crate::CompileOptions::default())
                .expect("sync csp cb compile");
        assert!(!sync_out.code.contains("__PyrisContext"));
        assert!(!sync_out.code.contains("__pyris_nonce"));
        assert!(!sync_out.code.contains("hono/secure-headers"));
        assert!(sync_out.code.contains("\"scriptSrc\""));

        let async_src = r#"
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
const app = new Hono();
app.use("*", secureHeaders({
  contentSecurityPolicy: {
    scriptSrc: [async (c) => c.req.header("x-id") ?? "0"],
  },
}));
app.get("/", (c) => c.text("ok"));
export default app;
"#;
        let async_out =
            crate::compile_source(async_src, "app.ts", &crate::CompileOptions::default())
                .expect("async csp cb compile");
        assert!(async_out.code.contains("__PyrisContext"));
    }
}
