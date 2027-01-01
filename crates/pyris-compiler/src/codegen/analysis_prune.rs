//! Dead JSX/middleware import pruning and known-import runtime feature classification.

use std::collections::HashSet;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::AppIR;
use crate::jsx_aot::{self, JsxContext};

use super::inliner::{InlineKind, InlineResponse, try_inline_dynamic_parts_with_jsx};
use super::middleware_fusion::{
    CustomMwStep, HonoValidatorGuard, is_prunable_official_mw_import,
};

#[derive(Default)]
pub(super) struct KnownImportFeatures {
    pub(super) needs_request: bool,
    pub(super) req_header: bool,
    pub(super) ctx_header_merge: bool,
    pub(super) ctx_var: bool,
    pub(super) ctx_body: bool,
    pub(super) ctx_new_response: bool,
    pub(super) ctx_render: bool,
    pub(super) ctx_html: bool,
}

fn extract_import_source(imp: &str) -> Option<&str> {
    let trimmed = imp.trim().trim_end_matches(';').trim_end();
    let quote = trimmed.as_bytes().last().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let without_end = &trimmed[..trimmed.len() - 1];
    let start = without_end.rfind(quote as char)?;
    Some(&without_end[start + 1..])
}

pub(super) fn apply_known_import_features(imp: &str, f: &mut KnownImportFeatures) -> bool {
    let Some(src) = extract_import_source(imp) else {
        return false;
    };
    match src {
        "zod"
        | "hono/http-exception"
        | "hono/timeout"
        | "hono/jsx"
        | "hono/jsx/jsx-runtime"
        | "hono/jsx/jsx-dev-runtime"
        | "hono/html" => true,
        "hono/powered-by" | "hono/secure-headers" => {
            f.ctx_header_merge = true;
            true
        }
        "hono/etag" | "hono/compress" | "hono/bearer-auth" | "hono/basic-auth" | "hono/csrf" => {
            f.needs_request = true;
            f.req_header = true;
            f.ctx_header_merge = true;
            true
        }
        "hono/cors" => {
            f.needs_request = true;
            f.req_header = true;
            f.ctx_header_merge = true;
            f.ctx_body = true;
            true
        }
        "hono/logger" | "hono/body-limit" => {
            f.needs_request = true;
            true
        }
        "hono/timing" => {
            f.ctx_var = true;
            f.ctx_header_merge = true;
            true
        }
        "hono/jwt" | "hono/request-id" => {
            f.needs_request = true;
            f.req_header = true;
            f.ctx_var = true;
            f.ctx_header_merge = true;
            true
        }
        "hono/streaming" => {
            f.needs_request = true;
            f.ctx_header_merge = true;
            f.ctx_new_response = true;
            true
        }
        "hono/cookie" => {
            f.needs_request = true;
            f.ctx_header_merge = true;
            true
        }
        "hono/jsx-renderer" => {
            f.ctx_render = true;
            f.ctx_html = true;
            f.ctx_body = true;
            f.ctx_header_merge = true;
            true
        }
        _ => false,
    }
}

pub(super) struct JsxPrunePlan {
    pub(super) skipped_stmt_indices: HashSet<usize>,
    pub(super) skipped_import_indices: HashSet<usize>,
    pub(super) skip_jsx_runtime_import: bool,
    pub(super) skip_jsx_renderer_import: bool,
    pub(super) skip_hono_html_import: bool,
    pub(super) kept_imports: Vec<String>,
}

pub(super) fn compute_jsx_prune_plan(
    app: &AppIR,
    inlined_only: &HashSet<String>,
    jsx_ctx: &JsxContext,
) -> JsxPrunePlan {
    if !jsx_ctx.has_jsx()
        && jsx_ctx.jsx_renderer_ids.is_empty()
        && jsx_ctx.raw_fn_ids.is_empty()
        && app.passthrough_imports.is_empty()
    {
        return JsxPrunePlan {
            skipped_stmt_indices: HashSet::new(),
            skipped_import_indices: HashSet::new(),
            skip_jsx_runtime_import: false,
            skip_jsx_renderer_import: false,
            skip_hono_html_import: false,
            kept_imports: Vec::new(),
        };
    }

    // Collect all non-inlined code outside of local JSX components
    let comp_indices: HashSet<usize> = jsx_ctx.components.values().map(|c| c.stmt_index).collect();
    let mut active_code = String::new();
    for (idx, stmt) in app.passthrough_stmts.iter().enumerate() {
        if !comp_indices.contains(&idx) || stmt.trim_start().starts_with("export ") {
            active_code.push_str(stmt);
            active_code.push('\n');
        }
    }
    for scope in &app.module_scopes {
        for s in &scope.stmts {
            active_code.push_str(s);
            active_code.push('\n');
        }
        for h in &scope.handlers {
            if !inlined_only.contains(&h.id) {
                active_code.push_str(&h.js_code);
                active_code.push('\n');
            }
        }
    }
    for mw in &app.middlewares {
        for h in &mw.handlers {
            if !inlined_only.contains(&h.id) {
                active_code.push_str(&h.js_code);
                active_code.push('\n');
            }
        }
    }
    for route in &app.routes {
        for h in &route.handlers {
            if !inlined_only.contains(&h.id)
                || (app.on_error.is_some() && h.js_code.contains("throw"))
            {
                active_code.push_str(&h.js_code);
                active_code.push('\n');
            }
        }
    }
    if let Some(nf) = &app.not_found {
        if !inlined_only.contains(&nf.id) {
            active_code.push_str(&nf.js_code);
            active_code.push('\n');
        }
    }
    if let Some(oe) = &app.on_error {
        // Even when inlined into __pyris_fetch catch blocks, identifiers referenced inside
        // app.onError (e.g. `HTTPException` in `err instanceof HTTPException`) remain live.
        active_code.push_str(&oe.js_code);
        active_code.push('\n');
    }
    for se in &app.sub_on_errors {
        active_code.push_str(&se.js_code);
        active_code.push('\n');
    }
    for s in &app.dynamic_stmts {
        active_code.push_str(s);
        active_code.push('\n');
    }

    // Fixed-point reachability for local JSX components
    let mut live_comps: HashSet<String> = HashSet::new();
    loop {
        let mut changed = false;
        for (name, comp) in &jsx_ctx.components {
            if live_comps.contains(name) || comp.stmt_index >= app.passthrough_stmts.len() {
                continue;
            }
            let stmt = &app.passthrough_stmts[comp.stmt_index];
            if stmt.trim_start().starts_with("export ")
                || jsx_aot::contains_ident(&active_code, name)
            {
                live_comps.insert(name.clone());
                active_code.push_str(stmt);
                active_code.push('\n');
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let skipped_stmt_indices: HashSet<usize> = jsx_ctx
        .components
        .iter()
        .filter(|(name, _)| !live_comps.contains(*name))
        .map(|(_, comp)| comp.stmt_index)
        .collect();

    let jsx_runtime_used = jsx_ctx
        .jsx_fns
        .iter()
        .chain(jsx_ctx.fragment_ids.iter())
        .any(|id| jsx_aot::contains_ident(&active_code, id));
    let jsx_renderer_used = jsx_ctx
        .jsx_renderer_ids
        .iter()
        .any(|id| jsx_aot::contains_ident(&active_code, id));
    let hono_html_used = jsx_ctx
        .html_tag_ids
        .iter()
        .chain(jsx_ctx.raw_fn_ids.iter())
        .any(|id| jsx_aot::contains_ident(&active_code, id));

    let skip_jsx_runtime_import = !jsx_ctx.jsx_fns.is_empty() && !jsx_runtime_used;
    let skip_jsx_renderer_import = !jsx_ctx.jsx_renderer_ids.is_empty() && !jsx_renderer_used;
    let skip_hono_html_import =
        (!jsx_ctx.html_tag_ids.is_empty() || !jsx_ctx.raw_fn_ids.is_empty()) && !hono_html_used;

    let const_active_code = if app.external_consts.is_empty() {
        String::new()
    } else {
        let mut buf = active_code.clone();
        for route in &app.routes {
            for h in &route.handlers {
                if inlined_only.contains(&h.id) {
                    buf.push_str(&h.js_code);
                    buf.push('\n');
                }
            }
        }
        if let Some(nf) = &app.not_found {
            if inlined_only.contains(&nf.id) {
                buf.push_str(&nf.js_code);
                buf.push('\n');
            }
        }
        buf
    };

    let mut skipped_import_indices: HashSet<usize> = HashSet::new();
    for (idx, imp) in app.passthrough_imports.iter().enumerate() {
        if jsx_aot::is_prunable_imported_jsx_import(
            imp,
            &jsx_ctx.imported_component_locals,
            &active_code,
        ) || is_prunable_official_mw_import(imp, &active_code)
            || (!app.external_consts.is_empty()
                && is_prunable_imported_const_import(imp, &app.external_consts, &const_active_code))
        {
            skipped_import_indices.insert(idx);
        }
    }

    let kept_imports: Vec<String> = app
        .passthrough_imports
        .iter()
        .enumerate()
        .filter(|(idx, imp)| {
            !(skipped_import_indices.contains(idx)
                || (skip_jsx_runtime_import && jsx_aot::is_jsx_runtime_import(imp))
                || (skip_jsx_renderer_import && jsx_aot::is_jsx_renderer_only_import(imp))
                || (skip_hono_html_import && jsx_aot::is_hono_html_only_import(imp)))
        })
        .map(|(_, imp)| imp.clone())
        .collect();

    JsxPrunePlan {
        skipped_stmt_indices,
        skipped_import_indices,
        skip_jsx_runtime_import,
        skip_jsx_renderer_import,
        skip_hono_html_import,
        kept_imports,
    }
}

pub(super) fn is_prunable_imported_const_import(
    imp: &str,
    external_consts: &std::collections::HashMap<String, crate::ir::ExternalConstValue>,
    active_code: &str,
) -> bool {
    let Some(src) = extract_import_source(imp) else {
        return false;
    };
    if !src.starts_with("./") && !src.starts_with("../") {
        return false;
    }
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, imp, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let oxc_ast::ast::Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return false;
    };
    let Some(specs) = &decl.specifiers else {
        return false;
    };
    if specs.is_empty() {
        return false;
    }
    for spec in specs {
        let local = match spec {
            oxc_ast::ast::ImportDeclarationSpecifier::ImportSpecifier(s) => s.local.name.as_str(),
            oxc_ast::ast::ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                d.local.name.as_str()
            }
            oxc_ast::ast::ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => return false,
        };
        if !external_consts.contains_key(local) || jsx_aot::contains_ident(active_code, local) {
            return false;
        }
    }
    true
}

pub(super) fn hono_validator_needs_cookie_obj(hv: &HonoValidatorGuard) -> bool {
    if hv.target != "cookie" {
        return false;
    }
    let Some(vi) = &hv.value_ident else {
        return false;
    };
    let hv_prefix = "__pyris_hv0_";
    let vn = vi.replace("__PYRIS_MW_", hv_prefix);
    let mut stmts: Vec<String> = Vec::new();
    for step in &hv.steps {
        match step {
            CustomMwStep::LocalConst { ident, expr } => {
                let lid = ident.replace("__PYRIS_MW_", hv_prefix);
                let lexpr = expr.replace("__PYRIS_MW_", hv_prefix);
                stmts.push(format!("const {lid} = {lexpr};"));
            }
            CustomMwStep::DestructDecl {
                is_const,
                pattern_js,
                expr,
                ..
            } => {
                let kw = if *is_const { "const" } else { "let" };
                let pat = pattern_js.replace("__PYRIS_MW_", hv_prefix);
                let lexpr = expr.replace("__PYRIS_MW_", hv_prefix);
                stmts.push(format!("{kw} {pat} = {lexpr};"));
            }
            CustomMwStep::Stmt(s) => stmts.push(s.replace("__PYRIS_MW_", hv_prefix)),
            CustomMwStep::Guard { cond, res, .. } => {
                let cjs = cond.replace("__PYRIS_MW_", hv_prefix);
                let rjs = res.body_expr.replace("__PYRIS_MW_", hv_prefix);
                stmts.push(format!("if ({cjs}) return {rjs};"));
            }
            CustomMwStep::SetVar { .. }
            | CustomMwStep::If { .. }
            | CustomMwStep::Try { .. }
            | CustomMwStep::Switch { .. }
            | CustomMwStep::Loop { .. } => return true,
        }
    }
    let ret = hv.return_expr.replace("__PYRIS_MW_", hv_prefix);
    stmts.push(format!("return {ret};"));
    super::dispatch::try_rewrite_validator_static_access(&stmts, &vn, "cookie", hv_prefix, None)
        .is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_import_source_handles_single_double_and_malformed_imports() {
        assert_eq!(
            extract_import_source("import { poweredBy } from 'hono/powered-by';"),
            Some("hono/powered-by")
        );
        assert_eq!(
            extract_import_source("import { cors } from \"hono/cors\""),
            Some("hono/cors")
        );
        assert_eq!(extract_import_source("import no_quotes;"), None);
        let mut f = KnownImportFeatures::default();
        assert!(!apply_known_import_features("import no_quotes;", &mut f));
        assert!(apply_known_import_features(
            "import { poweredBy } from 'hono/powered-by';",
            &mut f
        ));
        assert!(f.ctx_header_merge);
    }

    #[test]
    fn hono_validator_needs_cookie_obj_discriminates_target_and_value_ident() {
        let base = |target: &str, value_ident: Option<&str>, ret: &str| HonoValidatorGuard {
            target: target.to_string(),
            value_ident: value_ident.map(str::to_string),
            steps: Vec::new(),
            return_expr: ret.to_string(),
            may_return_response: false,
            is_async: false,
            has_user_call: false,
        };
        // Non-cookie target must always return false even when full value object is returned
        assert!(!hono_validator_needs_cookie_obj(&base(
            "query",
            Some("__PYRIS_MW_val"),
            "({ all: __PYRIS_MW_val })"
        )));
        // Cookie target with unused value_ident (None) must return false
        assert!(!hono_validator_needs_cookie_obj(&base(
            "cookie",
            None,
            "({ ok: true })"
        )));
        // Cookie target returning whole value object must return true
        assert!(hono_validator_needs_cookie_obj(&base(
            "cookie",
            Some("__PYRIS_MW_val"),
            "({ all: __PYRIS_MW_val })"
        )));
        // Cookie target accessing only a static property rewrites cleanly without cookie obj helper
        assert!(!hono_validator_needs_cookie_obj(&base(
            "cookie",
            Some("__PYRIS_MW_val"),
            "({ sid: __PYRIS_MW_val[\"sid\"] })"
        )));
    }
}

pub(super) fn can_inline_not_found_body(app: &AppIR, jsx_ctx: &JsxContext) -> Option<InlineResponse> {
    if !app.dynamic_stmts.is_empty() {
        return None;
    }
    can_inline_not_found_for_explicit_call(app, jsx_ctx)
}

/// Zero-Context inlinable custom `app.notFound(...)` body usable for explicit `c.notFound()`
/// calls inside static Zero-Context route handlers (even in hybrid apps with unrelated dynamic statements).
pub(super) fn can_inline_not_found_for_explicit_call(
    app: &AppIR,
    jsx_ctx: &JsxContext,
) -> Option<InlineResponse> {
    if app.dynamic_stmts.iter().any(|s| s.contains(".notFound(")) {
        return None;
    }
    let nf = app.not_found.as_ref()?;
    let inlined = super::inliner::try_inline_not_found_with_jsx(&nf.js_code, jsx_ctx)?;
    if inlined.is_async
        || !inlined.preamble.is_empty()
        || !inlined.steps.is_empty()
        || matches!(
            inlined.kind,
            InlineKind::RedirectDynamic | InlineKind::Throw
        )
        || super::inliner::contains_throw(&inlined)
    {
        return None;
    }
    Some(inlined)
}

pub(super) fn can_inline_not_found(app: &AppIR, jsx_ctx: &JsxContext) -> Option<InlineResponse> {
    if !app.middlewares.is_empty() {
        return None;
    }
    let mut nf = can_inline_not_found_body(app, jsx_ctx)?;
    let nf_vars = [(
        super::inliner_placeholder::MW_ROUTE_INDEX_SENTINEL.to_string(),
        "0".to_string(),
    )];
    super::inliner::resolve_mw_var_placeholders_in_response(&mut nf, &nf_vars, &[]);
    Some(nf)
}

// Optimization 39 & Cycle 59: Zero-context inlining for `(err, c) => ...` / `function(err, c) { ... }` onError handlers
pub(super) fn can_inline_on_error(app: &AppIR, jsx_ctx: &JsxContext) -> Option<InlineResponse> {
    use oxc_ast::ast::{BindingPattern, Expression, Statement};
    let oe = app.on_error.as_ref()?;
    let wrapped = format!("({});", oe.js_code);
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let expr = match &stmt.expression {
        Expression::ParenthesizedExpression(p) => &p.expression,
        other => other,
    };
    let (params, body_src, arrow_expr) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.r#async || arrow.params.items.len() != 2 {
                return None;
            }
            let src = &wrapped[arrow.body.span().start as usize..arrow.body.span().end as usize];
            (&arrow.params.items, src, arrow.body.as_expression())
        }
        Expression::FunctionExpression(func) => {
            if func.r#async || func.generator || func.params.items.len() != 2 {
                return None;
            }
            let body = func.body.as_ref()?;
            let src = &wrapped[body.span.start as usize..body.span.end as usize];
            if src.contains("this") {
                return None;
            }
            (&func.params.items, src, None)
        }
        _ => return None,
    };
    let BindingPattern::BindingIdentifier(err_id) = &params[0].pattern else {
        return None;
    };
    let BindingPattern::BindingIdentifier(c_id) = &params[1].pattern else {
        return None;
    };
    let err_name = err_id.name.as_str();
    let c_name = c_id.name.as_str();
    let needs_err_alias = err_name != "err" && body_src.contains(err_name);
    if needs_err_alias
        && (err_name == c_name
            || matches!(
                err_name,
                "request"
                    | "pathname"
                    | "env"
                    | "executionCtx"
                    | "__isHead"
                    | "__url"
                    | "__pathStart"
                    | "__queryStart"
            ))
    {
        return None;
    }
    let alias_prefix = if needs_err_alias {
        format!("const {err_name} = err; ")
    } else {
        String::new()
    };
    let synthetic = if let Some(Expression::ConditionalExpression(cond)) = arrow_expr {
        let test_src = &wrapped[cond.test.span().start as usize..cond.test.span().end as usize];
        let cons_src =
            &wrapped[cond.consequent.span().start as usize..cond.consequent.span().end as usize];
        let alt_src =
            &wrapped[cond.alternate.span().start as usize..cond.alternate.span().end as usize];
        format!("({c_name}) => {{ {alias_prefix}if ({test_src}) {{ return {cons_src}; }} return {alt_src}; }}")
    } else if needs_err_alias {
        if arrow_expr.is_some() {
            format!("({c_name}) => {{ {alias_prefix}return {body_src}; }}")
        } else if let Some(inner) = body_src.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            format!("({c_name}) => {{ {alias_prefix}{inner} }}")
        } else {
            return None;
        }
    } else {
        format!("({c_name}) => {body_src}")
    };
    let mut inlined = try_inline_dynamic_parts_with_jsx(&synthetic, &[], jsx_ctx, None)?;
    if inlined.steps.is_empty()
        && needs_err_alias
        && inlined.preamble.len() == 1
        && inlined.preamble[0] == format!("const {err_name} = err;")
    {
        let alias_stmt = inlined.preamble.remove(0);
        inlined
            .steps
            .push(super::inliner::InlinedStep::Stmt(alias_stmt));
    }
    if inlined.is_async
        || !inlined.preamble.is_empty()
        || matches!(inlined.kind, InlineKind::RawResponse)
        || super::inliner::contains_throw(&inlined)
    {
        return None;
    }
    Some(inlined)
}

#[cfg(test)]
mod external_const_prune_tests {
    use super::is_prunable_imported_const_import;
    use crate::ir::ExternalConstValue;
    use std::collections::HashMap;

    #[test]
    fn prunes_only_unused_relative_external_const_imports() {
        let mut consts = HashMap::new();
        consts.insert(
            "API_TOKEN".to_string(),
            ExternalConstValue::Str("secret".to_string()),
        );
        assert!(is_prunable_imported_const_import(
            r#"import { API_TOKEN } from "./config";"#,
            &consts,
            "export default { fetch() { return new Response('ok'); } };"
        ));
        assert!(!is_prunable_imported_const_import(
            r#"import { API_TOKEN } from "./config";"#,
            &consts,
            "export default { fetch() { return new Response(API_TOKEN); } };"
        ));
        assert!(!is_prunable_imported_const_import(
            "const notAnImport = 1;",
            &consts,
            ""
        ));
        assert!(!is_prunable_imported_const_import(
            r#"import { API_TOKEN } from "external-pkg";"#,
            &consts,
            ""
        ));
    }
}

