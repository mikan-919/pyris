//! Route dispatch helpers: path matchers, validator static-access rewriters, and logger/timing emitters.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ir::{AppIR, HttpMethod};

use super::inliner::{InlineResponse, InlinedStep};
use super::middleware_fusion::{CacheMw, CustomMwStep, LoggerMw, TimingMw};

pub(super) fn format_cache_call_args(ca: &CacheMw) -> (&'static str, String) {
    let fn_name = if ca.log_not_available {
        "__pyris_cache_w"
    } else {
        "__pyris_cache"
    };
    let name_s = format!("{:?}", ca.cache_name);
    let wait_s = if ca.wait { "true" } else { "false" };
    let cc_s = if ca.cache_control.is_empty() {
        "null".to_string()
    } else {
        let items: Vec<String> = ca
            .cache_control
            .iter()
            .map(|(k, v)| match v {
                Some(val) => format!("[{k:?}, {val:?}]"),
                None => format!("[{k:?}]"),
            })
            .collect();
        format!("[{}]", items.join(", "))
    };
    let vary_s = if ca.vary.is_empty() {
        "null".to_string()
    } else {
        let items: Vec<String> = ca.vary.iter().map(|v| format!("{v:?}")).collect();
        format!("[{}]", items.join(", "))
    };
    let codes_s = if ca.cacheable_status_codes == [200] {
        "null".to_string()
    } else {
        let items: Vec<String> = ca
            .cacheable_status_codes
            .iter()
            .map(|c| c.to_string())
            .collect();
        format!("[{}]", items.join(", "))
    };
    (fn_name, format!("{name_s}, {wait_s}, {cc_s}, {vary_s}, {codes_s}"))
}

pub(super) fn append_vary_header(headers: &mut BTreeMap<String, String>, token: &str) {
    match headers.get_mut("vary") {
        Some(existing) => {
            if !existing.split(',').any(|p| p.trim().eq_ignore_ascii_case(token)) {
                existing.push_str(", ");
                existing.push_str(token);
            }
        }
        None => {
            headers.insert("vary".to_string(), token.to_string());
        }
    }
}

pub(super) fn is_simple_static_mw_path(p: &str) -> bool {
    if p == "*" || p == "/*" {
        return true;
    }
    let check = p.strip_suffix("/*").unwrap_or(p);
    !check.contains('*') && !check.contains(':') && !check.contains('?')
}

pub(super) fn parsed_path_to_js_regex_with_params(
    path: &crate::path::ParsedPath,
) -> Option<(String, Vec<String>)> {
    use crate::path::PathSegment;
    if path.segments.is_empty() {
        return Some(("^\\/$".to_string(), Vec::new()));
    }
    let mut re = String::from("^");
    let mut params = Vec::new();
    let total = path.segments.len();
    for (idx, seg) in path.segments.iter().enumerate() {
        match seg {
            PathSegment::Static(s) => {
                re.push_str("\\/");
                for ch in s.chars() {
                    if matches!(
                        ch,
                        '\\' | '^' | '$' | '.' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '/'
                    ) {
                        re.push('\\');
                    }
                    re.push(ch);
                }
            }
            PathSegment::Param {
                name,
                regex: Some(custom_re),
                optional,
            } => {
                if custom_re.contains('/') || custom_re.contains('\n') || custom_re.contains('\r') {
                    return None;
                }
                params.push(name.clone());
                if *optional {
                    re.push_str("(?:\\/(");
                    re.push_str(custom_re);
                    re.push_str("))?");
                } else {
                    re.push_str("\\/(");
                    re.push_str(custom_re);
                    re.push(')');
                }
            }
            PathSegment::Param {
                name,
                regex: None,
                optional,
            } => {
                params.push(name.clone());
                if *optional {
                    re.push_str("(?:\\/([^\\/]+))?");
                } else {
                    re.push_str("\\/([^\\/]+)");
                }
            }
            PathSegment::Wildcard if idx + 1 == total => {
                re.push_str("(?:\\/.*)?");
            }
            PathSegment::Wildcard => {
                re.push_str("\\/[^\\/]*");
            }
            PathSegment::Compound { .. } => return None,
        }
    }
    if path.has_trailing_slash {
        re.push_str("\\/");
    }
    re.push('$');
    Some((re, params))
}

pub(super) fn emit_mw_path_test_expr(path: &crate::path::ParsedPath) -> String {
    let raw = path.raw.as_str();
    if raw == "*" || raw == "/*" {
        return "true".to_string();
    }
    if is_simple_static_mw_path(raw) {
        if let Some(prefix) = raw.strip_suffix("/*") {
            let prefix_slash = format!("{prefix}/");
            return format!("(pathname === {prefix:?} || pathname.startsWith({prefix_slash:?}))");
        }
        return format!("pathname === {raw:?}");
    }
    if let Some((re, _)) = parsed_path_to_js_regex_with_params(path) {
        return format!("/{re}/.test(pathname)");
    }
    format!("pathname === {raw:?}")
}

pub(super) fn parsed_path_to_js_regex(path: &crate::path::ParsedPath) -> Option<String> {
    use crate::path::PathSegment;
    if path.segments.is_empty() {
        return Some("^\\/$".to_string());
    }
    let mut re = String::from("^");
    let total = path.segments.len();
    for (idx, seg) in path.segments.iter().enumerate() {
        match seg {
            PathSegment::Static(s) => {
                re.push_str("\\/");
                for ch in s.chars() {
                    if matches!(
                        ch,
                        '\\' | '^' | '$' | '.' | '|' | '?' | '*' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '/'
                    ) {
                        re.push('\\');
                    }
                    re.push(ch);
                }
            }
            PathSegment::Param {
                regex: Some(custom_re),
                optional: false,
                ..
            } => {
                if custom_re.contains('/') || custom_re.contains('\n') || custom_re.contains('\r') {
                    return None;
                }
                re.push_str("\\/(?:");
                re.push_str(custom_re);
                re.push(')');
            }
            PathSegment::Param {
                regex: None,
                optional: false,
                ..
            } => {
                re.push_str("\\/[^\\/]+");
            }
            PathSegment::Wildcard if idx + 1 == total => {
                re.push_str("(?:\\/.*)?");
            }
            _ => return None,
        }
    }
    if path.has_trailing_slash {
        re.push_str("\\/");
    }
    re.push('$');
    Some(re)
}

pub(super) fn can_aot_method_not_allowed(app: &AppIR) -> bool {
    if !app.dynamic_stmts.is_empty()
        || app.not_found.is_some()
        || app.on_error.is_some()
        || !app.pending_route_imports.is_empty()
    {
        return false;
    }
    app.routes.iter().all(|r| {
        matches!(r.method, HttpMethod::All | HttpMethod::Head)
            || r.path.is_static()
            || parsed_path_to_js_regex(&r.path).is_some()
    })
}

pub(super) fn mw_path_covers(outer: &str, inner: &str) -> bool {
    if outer == "*" || outer == "/*" || outer == inner {
        return true;
    }
    if !is_simple_static_mw_path(outer) || !is_simple_static_mw_path(inner) {
        return false;
    }
    if let Some(op) = outer.strip_suffix("/*") {
        let target = inner.strip_suffix("/*").unwrap_or(inner);
        target == op || target.starts_with(&format!("{op}/"))
    } else {
        false
    }
}

pub(super) fn mw_paths_can_overlap(a: &str, b: &str) -> bool {
    if a == "*" || a == "/*" || b == "*" || b == "/*" {
        return true;
    }
    if !is_simple_static_mw_path(a) || !is_simple_static_mw_path(b) {
        return true;
    }
    mw_path_covers(a, b) || mw_path_covers(b, a)
}


fn is_js_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn contains_js_ident(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(ident) {
        let abs = start + pos;
        let end = abs + ident.len();
        let prev_ok = abs == 0 || !is_js_ident_byte(bytes[abs - 1]);
        let next_ok = end == bytes.len() || !is_js_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Strips redundant `?? undefined` from `(request.headers.get("...") ?? undefined)`.
pub(super) fn strip_header_nullish_undef(expr: &str) -> Option<&str> {
    let s = expr.trim();
    let inner = s
        .strip_prefix('(')
        .and_then(|t| t.strip_suffix(')'))
        .unwrap_or(s)
        .trim();
    let base = inner.strip_suffix("?? undefined")?.trim();
    if base.starts_with("request.headers.get(") && base.ends_with(')') {
        Some(base)
    } else {
        None
    }
}

/// Computes `(const_folded, alias_folded)` for `CustomMwStep::SetVar` steps:
/// - `const_folded[idx]`: SetVar was constant-folded to a string literal.
/// - `alias_folded[idx]`: SetVar directly aliases an earlier `LocalConst` identifier (no `__pyris_var_N` copy needed).
pub(super) fn compute_const_folded_setvars(steps: &[CustomMwStep]) -> (Vec<bool>, Vec<bool>) {
    let mut const_folded = vec![false; steps.len()];
    let mut alias_folded = vec![false; steps.len()];
    let mut const_strings: HashMap<String, String> = HashMap::new();
    let mut local_consts: HashSet<String> = HashSet::new();
    for (idx, step) in steps.iter().enumerate() {
        match step {
            CustomMwStep::LocalConst { ident, expr } => {
                local_consts.insert(ident.clone());
                if let Some(lit) = super::json_aot::extract_js_string_literal(expr) {
                    const_strings.insert(ident.clone(), lit);
                }
            }
            CustomMwStep::Guard { cond, .. } => {
                if let Some((id, lit)) = super::json_aot::extract_guarded_string_eq(cond) {
                    if local_consts.contains(&id) {
                        const_strings.insert(id, lit);
                    }
                }
            }
            CustomMwStep::SetVar { expr, .. } => {
                let trimmed = expr.trim();
                if const_strings.contains_key(trimmed)
                    || super::json_aot::extract_js_string_literal(expr).is_some()
                {
                    const_folded[idx] = true;
                } else if local_consts.contains(trimmed) {
                    alias_folded[idx] = true;
                }
            }
            CustomMwStep::Stmt(_)
            | CustomMwStep::DestructDecl { .. }
            | CustomMwStep::If { .. }
            | CustomMwStep::Try { .. }
            | CustomMwStep::Switch { .. }
            | CustomMwStep::Loop { .. } => {}
        }
    }
    (const_folded, alias_folded)
}

/// Returns `true` if `LocalConst` at `idx` (`request.headers.get(...) ?? undefined`) is ONLY
/// consumed by the immediately following `Guard` (`ident !== "lit"` or `!ident`), so we can
/// inline the bare `request.headers.get(...)` directly into the guard and drop the `const`.
pub(super) fn can_inline_header_const_into_next_guard(
    steps: &[CustomMwStep],
    idx: usize,
    ident: &str,
    skip_setvars: &[bool],
) -> bool {
    let Some(CustomMwStep::Guard { cond, res, .. }) = steps.get(idx + 1) else {
        return false;
    };
    let guard_uses_only_null_insensitive = super::json_aot::extract_guarded_string_eq(cond)
        .is_some_and(|(id, _)| id == ident)
        || cond.trim() == format!("!{ident}");
    if !guard_uses_only_null_insensitive || contains_js_ident(&res.body_expr, ident) {
        return false;
    }
    for (j, later) in steps.iter().enumerate().skip(idx + 2) {
        let used = match later {
            CustomMwStep::LocalConst { expr, .. } | CustomMwStep::Stmt(expr) => {
                contains_js_ident(expr, ident)
            }
            CustomMwStep::DestructDecl {
                pattern_js, expr, ..
            } => contains_js_ident(pattern_js, ident) || contains_js_ident(expr, ident),
            CustomMwStep::SetVar { expr, .. } => {
                !skip_setvars[j] && contains_js_ident(expr, ident)
            }
            CustomMwStep::Guard { cond, res, .. } => {
                contains_js_ident(cond, ident) || contains_js_ident(&res.body_expr, ident)
            }
            CustomMwStep::If { .. }
            | CustomMwStep::Try { .. }
            | CustomMwStep::Switch { .. }
            | CustomMwStep::Loop { .. } => {
                let mut buf = String::new();
                later.push_all_exprs(&mut buf);
                contains_js_ident(&buf, ident)
            }
        };
        if used {
            return false;
        }
    }
    true
}

/// Rewrites `hono/validator("header" | "cookie" | "param", (v, c) => ...)` when `v` is only accessed
/// via safe static property reads (`v.foo` or `v["foo"]`), eliminating `Object.fromEntries(request.headers)`,
/// `__pyris_cookies_obj(request)`, and `{ param: ... }` object allocations.
pub(super) fn emit_fast_decode(expr: &str, safe_raw: bool) -> String {
    if safe_raw {
        expr.to_string()
    } else if expr.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        format!("({expr}.indexOf(\"%\") === -1 ? {expr} : __pyris_decode({expr}))")
    } else {
        format!("__pyris_decode({expr})")
    }
}

pub(super) fn try_rewrite_validator_static_access(
    inner_stmts: &[String],
    val_var: &str,
    target: &str,
    hv_prefix: &str,
    param_exprs: Option<&HashMap<String, (String, bool)>>,
) -> Option<(Vec<String>, String)> {
    use oxc_ast::ast::{
        AssignmentTarget, Expression, ObjectPropertyKind, PropertyKey, Statement, UnaryOperator,
    };

    fn walk_stmt(
        stmt: &Statement<'_>,
        val_var: &str,
        refs: &mut Vec<(usize, usize, String)>,
    ) -> bool {
        match stmt {
            Statement::BlockStatement(blk) => {
                blk.body.iter().all(|s| walk_stmt(s, val_var, refs))
            }
            Statement::VariableDeclaration(vd) => vd.declarations.iter().all(|d| {
                d.init
                    .as_ref()
                    .is_none_or(|e| walk_expr(e, val_var, refs))
            }),
            Statement::ExpressionStatement(es) => walk_expr(&es.expression, val_var, refs),
            Statement::ReturnStatement(rs) => rs
                .argument
                .as_ref()
                .is_none_or(|e| walk_expr(e, val_var, refs)),
            Statement::IfStatement(ifs) => {
                walk_expr(&ifs.test, val_var, refs)
                    && walk_stmt(&ifs.consequent, val_var, refs)
                    && ifs
                        .alternate
                        .as_ref()
                        .is_none_or(|a| walk_stmt(a, val_var, refs))
            }
            _ => false,
        }
    }

    fn walk_expr(
        expr: &Expression<'_>,
        val_var: &str,
        refs: &mut Vec<(usize, usize, String)>,
    ) -> bool {
        use oxc_span::GetSpan;
        match expr {
            Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_) => true,
            Expression::Identifier(id) => id.name.as_str() != val_var,
            Expression::ParenthesizedExpression(p) => walk_expr(&p.expression, val_var, refs),
            Expression::UnaryExpression(u) => {
                if u.operator == UnaryOperator::Delete {
                    return false;
                }
                walk_expr(&u.argument, val_var, refs)
            }
            Expression::BinaryExpression(b) => {
                walk_expr(&b.left, val_var, refs) && walk_expr(&b.right, val_var, refs)
            }
            Expression::LogicalExpression(l) => {
                walk_expr(&l.left, val_var, refs) && walk_expr(&l.right, val_var, refs)
            }
            Expression::ConditionalExpression(c) => {
                walk_expr(&c.test, val_var, refs)
                    && walk_expr(&c.consequent, val_var, refs)
                    && walk_expr(&c.alternate, val_var, refs)
            }
            Expression::SequenceExpression(s) => {
                s.expressions.iter().all(|e| walk_expr(e, val_var, refs))
            }
            Expression::AwaitExpression(a) => walk_expr(&a.argument, val_var, refs),
            Expression::NewExpression(n) => {
                walk_expr(&n.callee, val_var, refs)
                    && n.arguments
                        .iter()
                        .all(|a| a.as_expression().is_some_and(|e| walk_expr(e, val_var, refs)))
            }
            Expression::CallExpression(c) => {
                walk_expr(&c.callee, val_var, refs)
                    && c.arguments
                        .iter()
                        .all(|a| a.as_expression().is_some_and(|e| walk_expr(e, val_var, refs)))
            }
            Expression::ArrayExpression(a) => a.elements.iter().all(|el| {
                el.as_expression()
                    .is_some_and(|e| walk_expr(e, val_var, refs))
            }),
            Expression::ObjectExpression(o) => o.properties.iter().all(|prop| match prop {
                ObjectPropertyKind::ObjectProperty(p) => {
                    let key_ok = match &p.key {
                        PropertyKey::StaticIdentifier(_)
                        | PropertyKey::StaticStringLiteral(_)
                        | PropertyKey::StringLiteral(_)
                        | PropertyKey::NumericLiteral(_) => true,
                        _ => false,
                    };
                    key_ok && walk_expr(&p.value, val_var, refs)
                }
                ObjectPropertyKind::SpreadProperty(sp) => walk_expr(&sp.argument, val_var, refs),
                ObjectPropertyKind::MethodProperty(_) => false,
            }),
            Expression::TemplateLiteral(t) => {
                t.expressions.iter().all(|e| walk_expr(e, val_var, refs))
            }
            Expression::AssignmentExpression(a) => {
                let left_ok = match &a.left {
                    AssignmentTarget::AssignmentTargetIdentifier(id) => id.name.as_str() != val_var,
                    _ => false,
                };
                left_ok && walk_expr(&a.right, val_var, refs)
            }
            Expression::StaticMemberExpression(mem) => {
                if let Expression::Identifier(id) = &mem.object {
                    if id.name.as_str() == val_var {
                        let span = mem.span();
                        refs.push((
                            span.start as usize,
                            span.end as usize,
                            mem.property.name.as_str().to_string(),
                        ));
                        return true;
                    }
                }
                walk_expr(&mem.object, val_var, refs)
            }
            Expression::ComputedMemberExpression(mem) => {
                if let Expression::Identifier(id) = &mem.object {
                    if id.name.as_str() == val_var {
                        let Expression::StringLiteral(s) = &mem.expression else {
                            return false;
                        };
                        let Some(key) = s.value.as_str() else {
                            return false;
                        };
                        let span = mem.span();
                        refs.push((span.start as usize, span.end as usize, key.to_string()));
                        return true;
                    }
                }
                walk_expr(&mem.object, val_var, refs) && walk_expr(&mem.expression, val_var, refs)
            }
            _ => false,
        }
    }

    let joined = inner_stmts.join(" ");
    let prefix = "function __pyris_hv_chk() { ";
    let suffix = " }";
    let wrapped = format!("{prefix}{joined}{suffix}");
    let allocator = oxc_allocator::Allocator::default();
    let parsed = oxc_parser::Parser::new(&allocator, &wrapped, oxc_span::SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::FunctionDeclaration(func) = &parsed.program.body[0] else {
        return None;
    };
    let body = func.body.as_ref()?;
    let mut refs: Vec<(usize, usize, String)> = Vec::new();
    for s in &body.statements {
        if !walk_stmt(s, val_var, &mut refs) {
            return None;
        }
    }

    let mut counts: HashMap<String, usize> = HashMap::new();
    for (_, _, key) in &refs {
        if target == "header" && key.as_str() != key.to_ascii_lowercase() {
            return None;
        }
        if target == "query"
            && (key.contains('%') || key.contains('+') || key.contains('&') || key.contains('='))
        {
            return None;
        }
        if matches!(
            key.as_str(),
            "__proto__"
                | "constructor"
                | "toString"
                | "valueOf"
                | "hasOwnProperty"
                | "isPrototypeOf"
                | "propertyIsEnumerable"
                | "toLocaleString"
        ) {
            return None;
        }
        *counts.entry(key.clone()).or_insert(0) += 1;
    }
    if counts.len() > 4 {
        return None;
    }

    let mut prelude_stmts: Vec<String> = Vec::new();
    let mut key_exprs: HashMap<String, String> = HashMap::new();
    let mut field_idx = 0usize;
    for (_, _, key) in &refs {
        if key_exprs.contains_key(key) {
            continue;
        }
        let (lookup, cheap) = match target {
            "header" => (format!("(request.headers.get({key:?}) ?? undefined)"), false),
            "cookie" => (format!("__pyris_get_cookie(request, {key:?})"), false),
            "query" => (
                format!("__pyris_query_val(__url, __queryStart, {key:?})"),
                false,
            ),
            "param" => {
                if let Some((expr, safe_raw)) = param_exprs.and_then(|m| m.get(key)) {
                    (emit_fast_decode(expr, *safe_raw), *safe_raw)
                } else {
                    ("undefined".to_string(), true)
                }
            }
            _ => return None,
        };
        if counts[key] >= 2 && !cheap {
            let local_name = format!("{hv_prefix}f{field_idx}");
            field_idx += 1;
            prelude_stmts.push(format!("const {local_name} = {lookup};"));
            key_exprs.insert(key.clone(), local_name);
        } else {
            key_exprs.insert(key.clone(), lookup);
        }
    }

    refs.sort_by_key(|(s, _, _)| *s);
    let mut out = String::with_capacity(wrapped.len());
    let mut cursor = prefix.len();
    let end_limit = wrapped.len() - suffix.len();
    for (s, e, key) in refs {
        if s < cursor || e > end_limit {
            return None;
        }
        out.push_str(&wrapped[cursor..s]);
        out.push_str(&key_exprs[&key]);
        cursor = e;
    }
    out.push_str(&wrapped[cursor..end_limit]);
    if target == "header" {
        out = super::inliner::simplify_header_coalesce(&out);
        // Round 44: Strip redundant `?? undefined` on `const <id> = (request.headers.get("...") ?? undefined);`
        // when immediately followed by `if (!<id>) return ...;` or `if (<id> !== "lit") return ...;`
        // and the guard return does not reference `<id>`.
        let trimmed = out.trim_start();
        if let Some(after_const) = trimmed.strip_prefix("const ") {
            if let Some((lhs, rest_after_eq)) = after_const.split_once(" = ") {
                let ident = lhs.trim();
                if !ident.is_empty()
                    && ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                {
                    if let Some((init_expr, after_semi)) = rest_after_eq.split_once(';') {
                        if let Some(base) = strip_header_nullish_undef(init_expr) {
                            let guard_str = after_semi.trim_start();
                            if let Some(after_if) = guard_str.strip_prefix("if (") {
                                if let Some((cond, after_cond)) = after_if.split_once(") return ") {
                                    let cond_t = cond.trim();
                                    let is_null_insensitive_guard = cond_t == format!("!{ident}")
                                        || super::json_aot::extract_guarded_string_eq(cond_t)
                                            .is_some_and(|(id, _)| id == ident);
                                    if is_null_insensitive_guard {
                                        if let Some((ret_expr, _)) = after_cond.split_once(';') {
                                            if !contains_js_ident(ret_expr, ident) {
                                                out = format!("const {ident} = {base};{after_semi}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Some((prelude_stmts, out))
}


pub(super) fn emit_logger_pre_stmt(lg: &LoggerMw) -> (String, String, bool) {
    emit_logger_pre_stmt_inner(lg)
}

fn emit_logger_pre_stmt_inner(lg: &LoggerMw) -> (String, String, bool) {
    if let Some(cond) = &lg.skip_cond {
        if lg.fn_expr == "console.log" {
            (
                format!(
                    "const __lskip = ({cond}) === true; let __lp, __lt; if (!__lskip) {{ __lp = __url.slice(__url.indexOf(\"/\", 8)); console.log(`<-- ${{method}} ${{__lp}}`); __lt = Date.now(); }}"
                ),
                "console.log".to_string(),
                true,
            )
        } else {
            (
                format!(
                    "const __lskip = ({cond}) === true; let __lp, __lf, __lt; if (!__lskip) {{ __lp = __url.slice(__url.indexOf(\"/\", 8)); __lf = {}; __lf(`<-- ${{method}} ${{__lp}}`); __lt = Date.now(); }}",
                    lg.fn_expr
                ),
                "__lf".to_string(),
                true,
            )
        }
    } else if lg.fn_expr == "console.log" {
        (
            "const __lp = __url.slice(__url.indexOf(\"/\", 8)); console.log(`<-- ${method} ${__lp}`); const __lt = Date.now();".to_string(),
            "console.log".to_string(),
            false,
        )
    } else {
        (
            format!(
                "const __lp = __url.slice(__url.indexOf(\"/\", 8)); const __lf = {}; __lf(`<-- ${{method}} ${{__lp}}`); const __lt = Date.now();",
                lg.fn_expr
            ),
            "__lf".to_string(),
            false,
        )
    }
}

pub(super) fn inlined_uses_timing_metrics(inlined: &InlineResponse) -> bool {
    if inlined.body_expr.contains("__pyris_tm_") {
        return true;
    }
    if inlined.preamble.iter().any(|p| p.contains("__pyris_tm_")) {
        return true;
    }
    inlined.steps.iter().any(|s| match s {
        InlinedStep::Stmt(st) => st.contains("__pyris_tm_"),
        InlinedStep::EarlyReturn(er) => {
            er.cond.contains("__pyris_tm_")
                || er.stmts.iter().any(|st| st.contains("__pyris_tm_"))
                || inlined_uses_timing_metrics(&er.res)
        }
        InlinedStep::TryReturn { stmts, res, .. } => {
            stmts.iter().any(|st| st.contains("__pyris_tm_")) || inlined_uses_timing_metrics(res)
        }
        InlinedStep::TryCatchReturn {
            stmts,
            catch_stmts,
            res,
            ..
        } => {
            stmts.iter().any(|st| st.contains("__pyris_tm_"))
                || catch_stmts.iter().any(|st| st.contains("__pyris_tm_"))
                || inlined_uses_timing_metrics(res)
        }
    })
}

pub(super) fn emit_timing_setup_and_finish(
    tm: &TimingMw,
    uses_metrics: bool,
    res_var: &str,
) -> (Option<String>, Option<String>) {
    if !tm.enabled {
        let setup = if uses_metrics {
            Some("const __tm = { h: [], t: new Map() };".to_string())
        } else {
            None
        };
        return (setup, None);
    }
    let tao_js = match &tm.cross_origin {
        Some(s) => format!("{s:?}"),
        None => "null".to_string(),
    };
    if uses_metrics {
        let setup = if tm.total {
            if let Some(cond) = &tm.skip_cond {
                format!(
                    "const __tm = {{ h: [], t: new Map() }}; if (!(({cond}) === true)) __pyris_tm_start(__tm, \"total\", {:?});",
                    tm.total_description
                )
            } else {
                format!(
                    "const __tm = {{ h: [], t: new Map() }}; __pyris_tm_start(__tm, \"total\", {:?});",
                    tm.total_description
                )
            }
        } else {
            "const __tm = { h: [], t: new Map() };".to_string()
        };
        let base_finish = format!(
            "__pyris_timing_finish({res_var}, __tm, {}, {}, {tao_js})",
            tm.total, tm.auto_end
        );
        let finish = if let Some(cond) = &tm.skip_cond {
            format!("(({cond}) === true ? {res_var} : {base_finish})")
        } else {
            base_finish
        };
        (Some(setup), Some(finish))
    } else {
        let esc_desc = tm
            .total_description
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let setup = if tm.total {
            if let Some(cond) = &tm.skip_cond {
                Some(format!("const __tt = ({cond}) === true ? null : performance.now();"))
            } else {
                Some("const __tt = performance.now();".to_string())
            }
        } else {
            None
        };
        let t0_arg = if tm.total { "__tt" } else { "null" };
        let base_finish = format!("__pyris_timing_end({res_var}, {t0_arg}, {esc_desc:?}, {tao_js})");
        let finish = if let Some(cond) = &tm.skip_cond {
            format!("(({cond}) === true ? {res_var} : {base_finish})")
        } else {
            base_finish
        };
        (setup, Some(finish))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::parse_path;

    #[test]
    fn parsed_path_to_js_regex_accepts_trailing_wildcard_and_rejects_interior_wildcard() {
        let trailing = parse_path("/files/*").expect("parse trailing wildcard");
        assert_eq!(
            parsed_path_to_js_regex(&trailing).as_deref(),
            Some("^\\/files(?:\\/.*)?$")
        );
        let interior = parse_path("/files/*/meta").expect("parse interior wildcard");
        assert_eq!(parsed_path_to_js_regex(&interior), None);
    }

    #[test]
    fn contains_js_ident_respects_identifier_boundaries() {
        assert!(contains_js_ident("return a + b;", "a"));
        assert!(contains_js_ident("const x = a;", "a"));
        assert!(!contains_js_ident("return a_1 + $a;", "a"));
        assert!(!contains_js_ident("return a1 + _a;", "a"));
    }

    #[test]
    fn try_rewrite_hono_validator_static_access_allows_exact_4_keys_and_rejects_5() {
        let body_4 = vec!["return { a: v.a, b: v.b, c: v.c, d: v.d };".to_string()];
        let res_4 = try_rewrite_validator_static_access(
            &body_4, "v", "header", "__hv0_", None,
        );
        assert!(
            res_4.is_some(),
            "expected exactly 4 distinct header keys to rewrite statically"
        );
        let (_, rewritten) = res_4.unwrap();
        assert!(rewritten.contains("request.headers.get(\"a\")"));
        assert!(rewritten.contains("request.headers.get(\"d\")"));

        let body_5 = vec!["return { a: v.a, b: v.b, c: v.c, d: v.d, e: v.e };".to_string()];
        let res_5 = try_rewrite_validator_static_access(
            &body_5, "v", "header", "__hv0_", None,
        );
        assert!(
            res_5.is_none(),
            "expected 5 distinct header keys to exceed static rewrite threshold"
        );
    }

    #[test]
    fn emit_logger_pre_stmt_distinguishes_default_console_log_from_custom_fn_with_skip_cond() {
        let default_lg = LoggerMw {
            fn_expr: "console.log".to_string(),
            skip_cond: Some("request.headers.get(\"x-no-log\") === \"1\"".to_string()),
        };
        let (pre_def, fn_def, has_skip_def) = emit_logger_pre_stmt(&default_lg);
        assert!(has_skip_def);
        assert_eq!(fn_def, "console.log");
        assert!(pre_def.contains("console.log(`<--"));
        assert!(!pre_def.contains("__lf"));

        let custom_lg = LoggerMw {
            fn_expr: "myLogger".to_string(),
            skip_cond: Some("request.headers.get(\"x-no-log\") === \"1\"".to_string()),
        };
        let (pre_cus, fn_cus, has_skip_cus) = emit_logger_pre_stmt(&custom_lg);
        assert!(has_skip_cus);
        assert_eq!(fn_cus, "__lf");
        assert!(pre_cus.contains("__lf = myLogger;"));
        assert!(!pre_cus.contains("console.log"));
    }
}
