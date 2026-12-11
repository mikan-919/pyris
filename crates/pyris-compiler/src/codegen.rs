//! Ahead-of-time JavaScript/ESM code generator for Pyris.
//!
//! Optimization highlights:
//! - Sync-first `fetch()` fast path (zero Promise allocation for sync handlers)
//! - Pre-allocated constant header options (zero `new Headers()` on common `c.text`/`c.json`/`c.html`)
//! - Zero-allocation `indexOf`/`startsWith` compiled segment matcher (no `split("/")` array allocation)
//! - Pre-bound per-route middleware pipelines (zero runtime middleware path matching)

use std::collections::{BTreeMap, HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_codegen::{Codegen, CodegenOptions};
use oxc_minifier::{Minifier, MinifierOptions};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::{AppIR, ExportKind, HandlerExpr, HttpMethod, RouteEntry};
use crate::jsx_aot::{self, JsxContext, JsxRendererMw};
use crate::path::PathSegment;
use crate::trie::{
    InlineCharClass, TrieNode, TrieParam, TrieRoute, emit_params, emit_trie, is_safe_raw_regex,
    match_inline_char_class,
};

/// Minify generated ESM JavaScript using `oxc_minifier` + `oxc_codegen`.
pub fn minify_js(code: &str) -> String {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, code, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return code.to_string();
    }
    let mut program = parsed.program;
    let ret = Minifier::new(MinifierOptions::default()).minify(&allocator, &mut program);
    Codegen::new()
        .with_options(CodegenOptions::minify())
        .with_scoping(ret.scoping)
        .build(&program)
        .code
}

/// Static analysis of which runtime helpers/methods the compiled app actually uses.
#[derive(Debug, Clone)]
struct RuntimeFeatures {
    needs_context: bool,
    needs_request: bool,
    req_param: bool,
    req_query: bool,
    req_header: bool,
    req_body: bool,
    req_parse_body: bool,
    req_validated: bool,
    req_route_meta: bool,
    ctx_header_merge: bool,
    ctx_var: bool,
    ctx_text: bool,
    ctx_json: bool,
    ctx_html: bool,
    ctx_body: bool,
    ctx_redirect: bool,
    ctx_new_response: bool,
    ctx_not_found: bool,
    ctx_render: bool,
    needs_json_const: bool,
    needs_html_const: bool,
    needs_jstr: bool,
    needs_jstr_dec: bool,
    needs_hesc: bool,
    needs_hesc_dec: bool,
    needs_hchild: bool,
    needs_hmap: bool,
    inline_char_classes: HashSet<InlineCharClass>,
    needs_query_helper: bool,
    needs_compose: bool,
    needs_compose2: bool,
    needs_single: bool,
    needs_head_helper: bool,
    needs_fetch_try: bool,
}

impl RuntimeFeatures {
    fn full(has_head_auto: bool) -> Self {
        Self {
            needs_context: true,
            needs_request: true,
            req_param: true,
            req_query: true,
            req_header: true,
            req_body: true,
            req_parse_body: true,
            req_validated: true,
            req_route_meta: true,
            ctx_header_merge: true,
            ctx_var: true,
            ctx_text: true,
            ctx_json: true,
            ctx_html: true,
            ctx_body: true,
            ctx_redirect: true,
            ctx_new_response: true,
            ctx_not_found: true,
            ctx_render: true,
            needs_json_const: true,
            needs_html_const: true,
            needs_jstr: true,
            needs_jstr_dec: true,
            needs_hesc: false,
            needs_hesc_dec: false,
            needs_hchild: false,
            needs_hmap: false,
            inline_char_classes: HashSet::new(),
            needs_query_helper: true,
            needs_compose: true,
            needs_compose2: true,
            needs_single: true,
            needs_head_helper: has_head_auto,
            needs_fetch_try: true,
        }
    }
}

fn can_fuse_404_middlewares(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
) -> bool {
    if app.not_found.is_some() || !app.dynamic_stmts.is_empty() || app.middlewares.is_empty() {
        return false;
    }
    let all_pure_static = app.middlewares.iter().all(|mw| {
        !mw.handlers.is_empty()
            && mw.handlers.iter().all(|h| {
                handler_code_map.get(&h.id).is_some_and(|mc| {
                    extract_static_header_middleware(mc, official_mw).is_some_and(|m| {
                        !m.non_options_only && m.bearer_tokens.is_empty() && m.basic_auths.is_empty()
                    }) || jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some()
                })
            })
    });
    if all_pure_static {
        let all_renderer_only = app.middlewares.iter().all(|mw| {
            mw.handlers.iter().all(|h| {
                handler_code_map
                    .get(&h.id)
                    .is_some_and(|mc| jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some())
            })
        });
        return all_renderer_only
            || app.middlewares.len() == 1
            || app
                .middlewares
                .iter()
                .all(|m| m.path.raw == "*" || m.path.raw == "/*");
    }
    // Round 13: Also fuse 404 when all middlewares are global static-header/renderer
    // plus pure auth-guard middlewares (bearerAuth / basicAuth) on any path!
    app.middlewares.iter().all(|mw| {
        !mw.handlers.is_empty() && {
            let is_global = mw.path.raw == "*" || mw.path.raw == "/*";
            mw.handlers.iter().all(|h| {
                handler_code_map.get(&h.id).is_some_and(|mc| {
                    if let Some(m) = extract_static_header_middleware(mc, official_mw) {
                        if m.non_options_only {
                            return false;
                        }
                        let is_auth_only = m.pre.is_empty()
                            && m.post.is_empty()
                            && m.post_delete.is_empty()
                            && (!m.bearer_tokens.is_empty() || !m.basic_auths.is_empty());
                        is_global || is_auth_only
                    } else {
                        is_global && jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some()
                    }
                })
            })
        }
    })
}

fn can_inline_not_found(app: &AppIR, jsx_ctx: &JsxContext) -> Option<InlineResponse> {
    if !app.middlewares.is_empty() || !app.dynamic_stmts.is_empty() {
        return None;
    }
    let nf = app.not_found.as_ref()?;
    let inlined = try_inline_dynamic_parts_with_jsx(&nf.js_code, &[], jsx_ctx, None)?;
    if inlined.is_async
        || !inlined.preamble.is_empty()
        || matches!(inlined.kind, InlineKind::RedirectDynamic)
    {
        return None;
    }
    Some(inlined)
}

// Optimization 39: Zero-context inlining for simple `(err, c) => c.json(...)` / `c.text(...)` onError handlers
fn can_inline_on_error(app: &AppIR, jsx_ctx: &JsxContext) -> Option<InlineResponse> {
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
    let Expression::ArrowFunctionExpression(arrow) = expr else {
        return None;
    };
    if arrow.r#async || arrow.params.items.len() != 2 {
        return None;
    }
    let BindingPattern::BindingIdentifier(err_id) = &arrow.params.items[0].pattern else {
        return None;
    };
    let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[1].pattern else {
        return None;
    };
    let body_src = &wrapped[arrow.body.span().start as usize..arrow.body.span().end as usize];
    let err_name = err_id.name.as_str();
    if err_name != "err" && body_src.contains(err_name) {
        return None;
    }
    let synthetic = format!("({}) => {body_src}", c_id.name.as_str());
    let inlined = try_inline_dynamic_parts_with_jsx(&synthetic, &[], jsx_ctx, None)?;
    if inlined.is_async
        || !inlined.preamble.is_empty()
        || matches!(inlined.kind, InlineKind::RedirectDynamic)
    {
        return None;
    }
    Some(inlined)
}

fn analyze_runtime_features(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    inlined_only_handlers: &HashSet<String>,
    jsx_ctx: &JsxContext,
    kept_imports_empty: bool,
) -> RuntimeFeatures {
    let has_get = app.routes.iter().any(|r| r.method == HttpMethod::Get);
    let has_head = app.routes.iter().any(|r| r.method == HttpMethod::Head);
    let has_head_auto = has_get && !has_head;

    let mut inline_char_classes = HashSet::new();
    for route in &app.routes {
        for seg in &route.path.segments {
            if let PathSegment::Param {
                regex: Some(re), ..
            } = seg
            {
                if let Some(cls) = match_inline_char_class(re) {
                    inline_char_classes.insert(cls);
                }
            }
        }
    }

    let official_mw = collect_official_mw_bindings(app);
    let fuse_404_mw = can_fuse_404_middlewares(app, handler_code_map, &official_mw, jsx_ctx);

    let mut all_non_inlined_code = String::new();
    for s in &app.passthrough_stmts {
        all_non_inlined_code.push_str(s);
        all_non_inlined_code.push('\n');
    }
    for scope in &app.module_scopes {
        for s in &scope.stmts {
            all_non_inlined_code.push_str(s);
            all_non_inlined_code.push('\n');
        }
        for h in &scope.handlers {
            if !inlined_only_handlers.contains(&h.id) {
                all_non_inlined_code.push_str(&h.js_code);
                all_non_inlined_code.push('\n');
            }
        }
    }

    let mut has_non_inlined_route = false;
    let mut needs_compose = !app.middlewares.is_empty() && !fuse_404_mw;
    let mut needs_compose2 = false;
    let mut needs_single = false;
    let mut has_dynamic_route = false;
    let mut has_user_call = false;
    let mut needs_json_const = false;
    let mut needs_html_const = false;
    let mut needs_decode_inline = false;
    let mut needs_jstr = false;
    let mut needs_jstr_dec = false;
    let mut needs_hesc = false;
    let mut needs_hesc_dec = false;
    let mut needs_hchild = false;
    let mut needs_hmap = false;
    let mut needs_query_helper = false;

    for mw in &app.middlewares {
        for h in &mw.handlers {
            if !inlined_only_handlers.contains(&h.id) {
                all_non_inlined_code.push_str(&h.js_code);
                all_non_inlined_code.push('\n');
            }
        }
    }

    for route in &app.routes {
        if !route.path.is_static() {
            has_dynamic_route = true;
        }
        let chain = build_route_chain(app, &[route]);
        let dummy_params = route_dummy_params(route);
        let allow_non_options =
            route.method != HttpMethod::Options && route.method != HttpMethod::All;
        let inline_parts = try_inline_chain(
            &chain,
            &dummy_params,
            allow_non_options,
            handler_code_map,
            &official_mw,
            jsx_ctx,
        );

        if let Some((inlined, static_mws)) = inline_parts {
            if inlined.has_user_call && !inlined.is_async {
                has_user_call = true;
            }
            if static_mws.is_empty() && inlined.status == 200 && inlined.extra_headers.is_empty() {
                match inlined.kind {
                    InlineKind::Json => needs_json_const = true,
                    InlineKind::Html => needs_html_const = true,
                    _ => {}
                }
            }
            let mut all_expr = format!("{} {}", inlined.preamble.join(" "), inlined.body_expr);
            for er in &inlined.early_returns {
                if static_mws.is_empty()
                    && er.res.status == 200
                    && er.res.extra_headers.is_empty()
                {
                    match er.res.kind {
                        InlineKind::Json => needs_json_const = true,
                        InlineKind::Html => needs_html_const = true,
                        _ => {}
                    }
                }
                all_expr.push(' ');
                all_expr.push_str(&er.cond);
                all_expr.push(' ');
                all_expr.push_str(&er.res.body_expr);
            }
            if all_expr.contains("__pyris_decode(") {
                needs_decode_inline = true;
            }
            if all_expr.contains("__pyris_jstr(") {
                needs_jstr = true;
            }
            if all_expr.contains("__pyris_jstr_dec(") {
                needs_jstr_dec = true;
            }
            if all_expr.contains("__pyris_hesc(") {
                needs_hesc = true;
            }
            if all_expr.contains("__pyris_hesc_dec(") {
                needs_hesc_dec = true;
                needs_hesc = true;
            }
            if all_expr.contains("__pyris_hchild(") {
                needs_hchild = true;
                needs_hesc = true;
            }
            if all_expr.contains("__pyris_hmap(") {
                needs_hmap = true;
            }
            if all_expr.contains("__pyris_query(") {
                needs_query_helper = true;
            }
        } else {
            has_non_inlined_route = true;
            if chain.len() == 2 {
                needs_compose2 = true;
            } else if chain.len() > 2 {
                needs_compose = true;
            } else {
                needs_single = true;
            }
            for h in &route.handlers {
                all_non_inlined_code.push_str(&h.js_code);
                all_non_inlined_code.push('\n');
            }
        }
    }

    let inlined_nf = can_inline_not_found(app, jsx_ctx);
    if let Some(nf_inlined) = &inlined_nf {
        if nf_inlined.has_user_call {
            has_user_call = true;
        }
        if nf_inlined.status == 200 && nf_inlined.extra_headers.is_empty() {
            match nf_inlined.kind {
                InlineKind::Json => needs_json_const = true,
                InlineKind::Html => needs_html_const = true,
                _ => {}
            }
        }
        if nf_inlined.body_expr.contains("__pyris_jstr(") {
            needs_jstr = true;
        }
        if nf_inlined.body_expr.contains("__pyris_hesc(") {
            needs_hesc = true;
        }
        if nf_inlined.body_expr.contains("__pyris_hchild(") {
            needs_hchild = true;
            needs_hesc = true;
        }
        if nf_inlined.body_expr.contains("__pyris_query(") {
            needs_query_helper = true;
        }
    } else if let Some(nf) = &app.not_found {
        all_non_inlined_code.push_str(&nf.js_code);
        all_non_inlined_code.push('\n');
    }
    let inlined_oe = can_inline_on_error(app, jsx_ctx);
    if let Some(oe_inlined) = &inlined_oe {
        if oe_inlined.has_user_call {
            has_user_call = true;
        }
        if oe_inlined.status == 200 && oe_inlined.extra_headers.is_empty() {
            match oe_inlined.kind {
                InlineKind::Json => needs_json_const = true,
                InlineKind::Html => needs_html_const = true,
                _ => {}
            }
        }
        if oe_inlined.body_expr.contains("__pyris_jstr(") {
            needs_jstr = true;
        }
        if oe_inlined.body_expr.contains("__pyris_hesc(") {
            needs_hesc = true;
        }
        if oe_inlined.body_expr.contains("__pyris_hchild(") {
            needs_hchild = true;
            needs_hesc = true;
        }
        if oe_inlined.body_expr.contains("__pyris_query(") {
            needs_query_helper = true;
        }
    } else if let Some(oe) = &app.on_error {
        all_non_inlined_code.push_str(&oe.js_code);
        all_non_inlined_code.push('\n');
    }

    // Conservative fallback when external imports remain or dynamic fallback registrations exist,
    // since imported middlewares/helpers (e.g. hono/cors, hono/cookie, hono/validator)
    // may call arbitrary Context/HonoRequest methods.
    if !kept_imports_empty || !app.dynamic_stmts.is_empty() {
        let mut full = RuntimeFeatures::full(has_head_auto);
        full.inline_char_classes = inline_char_classes;
        full.needs_hesc = needs_hesc;
        full.needs_hesc_dec = needs_hesc_dec;
        full.needs_hchild = needs_hchild;
        full.needs_hmap = needs_hmap;
        return full;
    }

    let needs_context = has_non_inlined_route
        || (!app.middlewares.is_empty() && !fuse_404_mw)
        || (app.not_found.is_some() && inlined_nf.is_none())
        || (app.on_error.is_some() && inlined_oe.is_none());

    if !needs_context {
        return RuntimeFeatures {
            needs_context: false,
            needs_request: false,
            req_param: needs_decode_inline,
            req_query: false,
            req_header: false,
            req_body: false,
            req_parse_body: false,
            req_validated: false,
            req_route_meta: false,
            ctx_header_merge: false,
            ctx_var: false,
            ctx_text: false,
            ctx_json: false,
            ctx_html: false,
            ctx_body: false,
            ctx_redirect: false,
            ctx_new_response: false,
            ctx_not_found: false,
            ctx_render: false,
            needs_json_const,
            needs_html_const,
            needs_jstr,
            needs_jstr_dec,
            needs_hesc,
            needs_hesc_dec,
            needs_hchild,
            needs_hmap,
            inline_char_classes,
            needs_query_helper,
            needs_compose: false,
            needs_compose2: false,
            needs_single: false,
            needs_head_helper: false,
            needs_fetch_try: has_user_call || app.on_error.is_some(),
        };
    }

    let src = &all_non_inlined_code;
    let req_param = has_dynamic_route || needs_decode_inline || src.contains(".param(");
    let req_query = src.contains(".query(") || src.contains(".queries(");
    let req_header = src.contains(".header(");
    let req_body = src.contains(".json(")
        || src.contains(".text(")
        || src.contains(".arrayBuffer(")
        || src.contains(".blob(")
        || src.contains(".formData(");
    let req_parse_body = src.contains(".parseBody(");
    let req_validated =
        src.contains(".valid(") || src.contains(".addValidatedData(") || src.contains("bodyCache");
    let req_route_meta = src.contains(".routePath") || src.contains(".matchedRoutes");
    let needs_request = src.contains(".req")
        || src.contains(".param(")
        || req_parse_body
        || req_validated
        || req_route_meta;

    let ctx_header_merge = !app.middlewares.is_empty()
        || src.contains(".header(")
        || src.contains(".res")
        || src.contains(".newResponse(");
    let ctx_var = src.contains(".set(") || src.contains(".get(") || src.contains(".var");
    let ctx_json = src.contains(".json(");
    let ctx_body = src.contains(".body(");
    let ctx_redirect = src.contains(".redirect(");
    let ctx_new_response = src.contains(".newResponse(");
    let ctx_not_found = src.contains(".notFound(");
    let ctx_render = src.contains(".render(")
        || src.contains(".setRenderer(")
        || src.contains(".setLayout(")
        || src.contains(".getLayout(");
    let ctx_html = src.contains(".html(") || ctx_render;
    let ctx_text = true; // default notFound / onError use c.text()

    RuntimeFeatures {
        needs_context: true,
        needs_request,
        req_param,
        req_query,
        req_header,
        req_body,
        req_parse_body,
        req_validated,
        req_route_meta,
        ctx_header_merge,
        ctx_var,
        ctx_text,
        ctx_json,
        ctx_html,
        ctx_body,
        ctx_redirect,
        ctx_new_response,
        ctx_not_found,
        ctx_render,
        needs_json_const: needs_json_const || ctx_json,
        needs_html_const: needs_html_const || ctx_html,
        needs_jstr,
        needs_jstr_dec,
        needs_hesc,
        needs_hesc_dec,
        needs_hchild,
        needs_hmap,
        inline_char_classes,
        needs_query_helper,
        needs_compose,
        needs_compose2,
        needs_single,
        needs_head_helper: has_head_auto,
        needs_fetch_try: true,
    }
}

fn route_dummy_params(route: &RouteEntry) -> Vec<TrieParam> {
    let mut out = Vec::new();
    for seg in &route.path.segments {
        match seg {
            PathSegment::Param { name, regex, .. } => {
                let safe_raw = regex.as_deref().is_some_and(is_safe_raw_regex);
                out.push(TrieParam {
                    name: name.clone(),
                    expr: "__s".to_string(),
                    safe_raw,
                });
            }
            PathSegment::Compound { param_names, .. } => {
                for name in param_names {
                    out.push(TrieParam {
                        name: name.clone(),
                        expr: "__s".to_string(),
                        safe_raw: false,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// Collect handler IDs that are ONLY used in Zero-Context inlined / fused routes,
/// so their `const __h_N = ...;` declarations can be omitted completely.
fn find_inlined_only_handlers(
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    jsx_ctx: &JsxContext,
) -> HashSet<String> {
    let official_mw = collect_official_mw_bindings(app);
    let fuse_404_mw = can_fuse_404_middlewares(app, handler_code_map, &official_mw, jsx_ctx);
    let mut used_directly = HashSet::<String>::new();
    let mut inlined_ids = HashSet::<String>::new();

    for mw in &app.middlewares {
        for h in &mw.handlers {
            if fuse_404_mw {
                inlined_ids.insert(h.id.clone());
            } else {
                used_directly.insert(h.id.clone());
            }
        }
    }
    if let Some(nf) = &app.not_found {
        if can_inline_not_found(app, jsx_ctx).is_some() {
            inlined_ids.insert(nf.id.clone());
        } else {
            used_directly.insert(nf.id.clone());
        }
    }
    if let Some(oe) = &app.on_error {
        used_directly.insert(oe.id.clone());
    }

    for route in &app.routes {
        let chain = build_route_chain(app, &[route]);
        let dummy_params = route_dummy_params(route);
        let allow_non_options =
            route.method != HttpMethod::Options && route.method != HttpMethod::All;
        let can_inline = try_inline_chain(
            &chain,
            &dummy_params,
            allow_non_options,
            handler_code_map,
            &official_mw,
            jsx_ctx,
        )
        .is_some();
        if can_inline {
            if let Some(last_id) = chain.last() {
                inlined_ids.insert(last_id.clone());
            }
        } else {
            for id in chain {
                used_directly.insert(id);
            }
        }
    }

    inlined_ids
        .into_iter()
        .filter(|id| !used_directly.contains(id))
        .collect()
}

struct JsxPrunePlan {
    skipped_stmt_indices: HashSet<usize>,
    skipped_import_indices: HashSet<usize>,
    skip_jsx_runtime_import: bool,
    skip_jsx_renderer_import: bool,
    skip_hono_html_import: bool,
    kept_imports_empty: bool,
}

fn compute_jsx_prune_plan(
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
            kept_imports_empty: app.passthrough_imports.is_empty(),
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
            if !inlined_only.contains(&h.id) {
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
        if !inlined_only.contains(&oe.id) {
            active_code.push_str(&oe.js_code);
            active_code.push('\n');
        }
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
            if stmt.trim_start().starts_with("export ") || jsx_aot::contains_ident(&active_code, name) {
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

    let mut skipped_import_indices: HashSet<usize> = HashSet::new();
    for (idx, imp) in app.passthrough_imports.iter().enumerate() {
        if jsx_aot::is_prunable_imported_jsx_import(
            imp,
            &jsx_ctx.imported_component_locals,
            &active_code,
        ) || is_prunable_official_mw_import(imp, &active_code)
        {
            skipped_import_indices.insert(idx);
        }
    }

    let kept_imports_empty = app.passthrough_imports.iter().enumerate().all(|(idx, imp)| {
        skipped_import_indices.contains(&idx)
            || (skip_jsx_runtime_import && jsx_aot::is_jsx_runtime_import(imp))
            || (skip_jsx_renderer_import && jsx_aot::is_jsx_renderer_only_import(imp))
            || (skip_hono_html_import && jsx_aot::is_hono_html_only_import(imp))
    });

    JsxPrunePlan {
        skipped_stmt_indices,
        skipped_import_indices,
        skip_jsx_runtime_import,
        skip_jsx_renderer_import,
        skip_hono_html_import,
        kept_imports_empty,
    }
}

/// Emit a standalone, runnable ESM module from a statically analyzed `AppIR`.
pub fn generate_esm(app: &AppIR) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str("// Generated by Pyris AOT compiler\n");

    let jsx_ctx = JsxContext::from_app(app);

    let mut handler_code_map = HashMap::<String, String>::new();
    for mw in &app.middlewares {
        for h in &mw.handlers {
            handler_code_map.insert(h.id.clone(), h.js_code.clone());
        }
    }
    for route in &app.routes {
        for h in &route.handlers {
            handler_code_map.insert(h.id.clone(), h.js_code.clone());
        }
    }

    let inlined_only = find_inlined_only_handlers(app, &handler_code_map, &jsx_ctx);
    let prune = compute_jsx_prune_plan(app, &inlined_only, &jsx_ctx);
    let features = analyze_runtime_features(
        app,
        &handler_code_map,
        &inlined_only,
        &jsx_ctx,
        prune.kept_imports_empty,
    );

    // 1. Passthrough imports (pruning unused hono/jsx, hono/jsx-renderer, hono/html, and inlined cross-file JSX imports)
    let mut emitted_any_import = false;
    for (idx, imp) in app.passthrough_imports.iter().enumerate() {
        if prune.skipped_import_indices.contains(&idx) {
            continue;
        }
        if prune.skip_jsx_runtime_import && jsx_aot::is_jsx_runtime_import(imp) {
            continue;
        }
        if prune.skip_jsx_renderer_import && jsx_aot::is_jsx_renderer_only_import(imp) {
            continue;
        }
        if prune.skip_hono_html_import && jsx_aot::is_hono_html_only_import(imp) {
            continue;
        }
        out.push_str(imp);
        out.push('\n');
        emitted_any_import = true;
    }
    if emitted_any_import {
        out.push('\n');
    }

    // 2. Passthrough top-level statements (pruning fully-inlined local JSX components)
    let mut emitted_any_stmt = false;
    for (idx, stmt) in app.passthrough_stmts.iter().enumerate() {
        if prune.skipped_stmt_indices.contains(&idx) {
            continue;
        }
        out.push_str(stmt);
        out.push('\n');
        emitted_any_stmt = true;
    }
    if emitted_any_stmt {
        out.push('\n');
    }

    // 2.5. Lexically isolated module scopes for imported cross-file sub-apps
    for scope in &app.module_scopes {
        out.push_str(&format!("// Module scope: {}\n", scope.label));
        let ids: Vec<&str> = scope.handlers.iter().map(|h| h.id.as_str()).collect();
        out.push_str(&format!("const [{}] = (() => {{\n", ids.join(", ")));
        for stmt in &scope.stmts {
            for line in stmt.lines() {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str("  return [\n");
        for h in &scope.handlers {
            out.push_str("    ");
            out.push_str(&h.js_code);
            out.push_str(",\n");
        }
        out.push_str("  ];\n");
        out.push_str("})();\n\n");
    }

    // 3. Hoisted handler & middleware functions

    let mut emitted_handlers = HashMap::<String, ()>::new();
    for mw in &app.middlewares {
        for h in &mw.handlers {
            emit_handler(&mut out, h, &mut emitted_handlers, &inlined_only);
        }
    }
    for route in &app.routes {
        for h in &route.handlers {
            emit_handler(&mut out, h, &mut emitted_handlers, &inlined_only);
        }
    }
    if let Some(nf) = &app.not_found {
        emit_handler(&mut out, nf, &mut emitted_handlers, &inlined_only);
    }
    if let Some(oe) = &app.on_error {
        emit_handler(&mut out, oe, &mut emitted_handlers, &inlined_only);
    }

    // 4. Hoisted regexes for `:param{regex}` and compound segments (`:name.:ext`)
    let mut regex_table: Vec<String> = Vec::new();
    let mut regex_map: HashMap<String, usize> = HashMap::new();
    for route in &app.routes {
        for seg in &route.path.segments {
            let maybe_re = match seg {
                PathSegment::Param {
                    regex: Some(re), ..
                } if match_inline_char_class(re).is_none() => Some(re),
                PathSegment::Compound { regex, .. } => Some(regex),
                _ => None,
            };
            if let Some(re) = maybe_re {
                if !regex_map.contains_key(re) {
                    let idx = regex_table.len();
                    regex_table.push(re.clone());
                    regex_map.insert(re.clone(), idx);
                }
            }
        }
    }
    if !regex_table.is_empty() {
        out.push('\n');
        for (idx, re) in regex_table.iter().enumerate() {
            let escaped = re.replace('/', "\\/");
            out.push_str(&format!("const __re_{idx} = /^(?:{escaped})$/;\n"));
        }
    }

    // 5. Tree-shaken minimal Hono-compatible runtime helpers
    out.push('\n');
    emit_runtime(&mut out, &features);

    // 6. Custom or default notFound / onError helpers (Optimization 49: tree-shake when unused)
    if features.needs_context {
        let needs_nf_fn = features.needs_single
            || features.needs_compose
            || features.needs_compose2
            || features.ctx_not_found
            || (app.not_found.is_some() && can_inline_not_found(app, &jsx_ctx).is_none());
        if needs_nf_fn {
            if let Some(nf) = &app.not_found {
                out.push_str(&format!(
                    "const __pyris_not_found = (c) => {}(c);\n",
                    nf.id
                ));
            } else {
                out.push_str("const __pyris_not_found = (c) => c.text(\"404 Not Found\", 404);\n");
            }
        }

        let needs_oe_fn = features.needs_single
            || features.needs_compose
            || features.needs_compose2
            || (features.needs_fetch_try && can_inline_on_error(app, &jsx_ctx).is_none());
        if needs_oe_fn {
            if let Some(oe) = &app.on_error {
                out.push_str(&format!(
                    "const __pyris_on_error = (err, c) => {}(err, c);\n",
                    oe.id
                ));
            } else {
                out.push_str(
                    "const __pyris_on_error = (err, c) => (err && typeof err.getResponse === \"function\") ? err.getResponse() : c.text(\"Internal Server Error\", 500);\n",
                );
            }
        }
    }

    // 7. Compiled fetch dispatcher
    out.push('\n');
    if !app.dynamic_stmts.is_empty() {
        out.push_str(DYNAMIC_FALLBACK_RUNTIME_JS);
        out.push_str("\nconst __pyris_dyn = new __PyrisFallbackRouter();\n\n");
    }
    let mut header_pool = FusedHeaderPool::default();
    let mut chain_pool = ChainPool::default();
    let mut fetch_buf = String::with_capacity(4096);
    emit_fetch_function(
        &mut fetch_buf,
        app,
        &regex_map,
        &handler_code_map,
        &features,
        &jsx_ctx,
        &mut header_pool,
        &mut chain_pool,
    );
    if fetch_buf.contains("__NOT_FOUND_404") {
        out.push_str("const __NOT_FOUND_404 = { status: 404 };\n");
    }
    header_pool.emit_decls(&mut out);
    chain_pool.emit_decls(&mut out);
    out.push_str(&fetch_buf);

    // 8. Exported app object with `fetch` and `request`
    if app.dynamic_stmts.is_empty() {
        out.push_str(&format!(
            "\nconst {} = {{\n  fetch: __pyris_fetch,\n  request: __pyris_request,\n}};\n",
            app.app_name
        ));
    } else {
        out.push_str(&format!(
            "\nconst {} = __pyris_dyn.attach({{\n  fetch: __pyris_fetch,\n  request: __pyris_request,\n}});\n",
            app.app_name
        ));
        out.push_str("\n// Dynamic fallback registrations (executed once at module load)\n");
        for stmt in &app.dynamic_stmts {
            out.push_str(stmt);
            out.push('\n');
        }
    }

    match &app.export_kind {
        ExportKind::Default => {
            out.push_str(&format!("export default {};\n", app.app_name));
        }
        ExportKind::Named(export_name) => {
            if export_name == &app.app_name {
                out.push_str(&format!("export {{ {} }};\n", app.app_name));
            } else {
                out.push_str(&format!(
                    "export {{ {} as {} }};\n",
                    app.app_name, export_name
                ));
            }
        }
        ExportKind::None => {}
    }

    out
}

fn emit_handler(
    out: &mut String,
    h: &HandlerExpr,
    emitted: &mut HashMap<String, ()>,
    inlined_only: &HashSet<String>,
) {
    if h.from_module_scope || emitted.contains_key(&h.id) || inlined_only.contains(&h.id) {
        return;
    }
    emitted.insert(h.id.clone(), ());
    out.push_str(&format!("const {} = {};\n", h.id, h.js_code));
}

/// Build the pre-resolved, registration-ordered handler chain for a route.
fn build_route_chain(app: &AppIR, routes: &[&RouteEntry]) -> Vec<String> {
    let mut items: Vec<(usize, String)> = Vec::new();

    if let Some(first_route) = routes.first() {
        for mw in &app.middlewares {
            if mw.path.matches_route_pattern(&first_route.path) {
                for h in &mw.handlers {
                    items.push((mw.order, h.id.clone()));
                }
            }
        }
    }

    for r in routes {
        for h in &r.handlers {
            items.push((r.order, h.id.clone()));
        }
    }

    items.sort_by_key(|(order, _)| *order);
    items.into_iter().map(|(_, id)| id).collect()
}

#[derive(Default)]
struct FusedHeaderPool {
    entries: Vec<(u16, BTreeMap<String, String>)>,
}

impl FusedHeaderPool {
    fn intern(&mut self, status: u16, headers: BTreeMap<String, String>) -> usize {
        if let Some(idx) = self
            .entries
            .iter()
            .position(|(st, h)| *st == status && h == &headers)
        {
            return idx;
        }
        let idx = self.entries.len();
        self.entries.push((status, headers));
        idx
    }

    fn emit_decls(&self, out: &mut String) {
        if self.entries.is_empty() {
            return;
        }
        for (idx, (status, map)) in self.entries.iter().enumerate() {
            if map.is_empty() {
                out.push_str(&format!("const __HDR_{idx} = {{ status: {status} }};\n"));
            } else {
                let pairs: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{k:?}: {v:?}"))
                    .collect();
                out.push_str(&format!(
                    "const __HDR_{idx} = {{ status: {status}, headers: {{ {} }} }};\n",
                    pairs.join(", ")
                ));
            }
        }
        out.push('\n');
    }
}

/// Optimization 20: Hoist handler chain arrays `[__h_0, __h_1, ...]` to module scope
/// to eliminate per-request array allocation on non-inlined middleware routes.
#[derive(Default)]
struct ChainPool {
    entries: Vec<Vec<String>>,
}

impl ChainPool {
    fn intern(&mut self, chain: &[String]) -> usize {
        if let Some(idx) = self.entries.iter().position(|e| e.as_slice() == chain) {
            return idx;
        }
        let idx = self.entries.len();
        self.entries.push(chain.to_vec());
        idx
    }

    fn emit_decls(&self, out: &mut String) {
        if self.entries.is_empty() {
            return;
        }
        for (idx, chain) in self.entries.iter().enumerate() {
            out.push_str(&format!(
                "const __CH_{idx} = [{}];\n",
                chain.join(", ")
            ));
        }
        out.push('\n');
    }
}

struct BasicAuthGuard {
    expected_b64: String,
    realm: String,
    invalid_message: String,
}

struct StaticHeaderMw {
    pre: Vec<(String, String)>,
    post: Vec<(String, String)>,
    post_delete: Vec<String>,
    non_options_only: bool,
    bearer_tokens: Vec<String>,
    basic_auths: Vec<BasicAuthGuard>,
}

#[derive(Default)]
struct OfficialMwBindings {
    powered_by: HashSet<String>,
    secure_headers: HashSet<String>,
    cors: HashSet<String>,
    bearer_auth: HashSet<String>,
    basic_auth: HashSet<String>,
}

fn encode_base64(input: &[u8]) -> String {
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

fn is_prunable_official_mw_import(import_stmt: &str, active_code: &str) -> bool {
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

fn parse_static_csp_object(obj: &oxc_ast::ast::ObjectExpression<'_>) -> Option<String> {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, ObjectPropertyKind, PropertyKey};
    let mut parts: Vec<String> = Vec::new();
    for prop in &obj.properties {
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
        let dir_name = camel_to_kebab_csp(key);
        let mut dir_val = dir_name;
        match &p.value {
            Expression::StringLiteral(s) => {
                dir_val.push(' ');
                dir_val.push_str(s.value.as_str()?);
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    let ArrayExpressionElement::StringLiteral(s) = el else {
                        return None;
                    };
                    dir_val.push(' ');
                    dir_val.push_str(s.value.as_str()?);
                }
            }
            _ => return None,
        }
        parts.push(dir_val);
    }
    Some(parts.join("; "))
}

fn collect_official_mw_bindings(app: &AppIR) -> OfficialMwBindings {
    use oxc_ast::ast::{ImportDeclarationSpecifier, ModuleExportName, Statement};

    let mut out = OfficialMwBindings::default();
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
                } else if src == "hono/secure-headers" && imported == "secureHeaders" {
                    out.secure_headers.insert(local);
                } else if src == "hono/cors" && imported == "cors" {
                    out.cors.insert(local);
                } else if src == "hono/bearer-auth" && imported == "bearerAuth" {
                    out.bearer_auth.insert(local);
                } else if src == "hono/basic-auth"
                    && imported == "basicAuth"
                    && app.on_error.is_none()
                {
                    out.basic_auth.insert(local);
                }
            }
        }
    }
    out
}

/// Detect pure static-header middlewares:
/// 1. Official `poweredBy()` / `poweredBy({ serverName: "..." })` from `hono/powered-by`
/// 2. Official `secureHeaders()` (default options) from `hono/secure-headers`
/// 3. Inline `async (c, next) => { [c.header("k", "v");]* await next(); [c.header("k", "v");]* }`
/// so they can be fused into pre-allocated ResponseInit objects at compile time.
fn extract_static_header_middleware(
    js_code: &str,
    official: &OfficialMwBindings,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, ObjectPropertyKind, PropertyKey, Statement,
    };

    let wrapped = format!("({js_code});");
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

    // Official middleware factory calls: poweredBy(...) / secureHeaders()
    if let Expression::CallExpression(call) = expr {
        if let Expression::Identifier(callee) = &call.callee {
            let name = callee.name.as_str();
            if official.powered_by.contains(name) {
                if call.arguments.is_empty() {
                    return Some(StaticHeaderMw {
                        pre: Vec::new(),
                        post: vec![("x-powered-by".to_string(), "Hono".to_string())],
                        post_delete: Vec::new(),
                        non_options_only: false,
                        bearer_tokens: Vec::new(),
                        basic_auths: Vec::new(),
                    });
                }
                if call.arguments.len() == 1 {
                    if let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    {
                        let mut server_name: Option<String> = None;
                        let mut valid = true;
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                valid = false;
                                break;
                            };
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => {
                                    valid = false;
                                    break;
                                }
                            };
                            if key == "serverName" {
                                if let Expression::StringLiteral(s) = &p.value {
                                    server_name = s.value.as_str().map(|v| v.to_string());
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else {
                                valid = false;
                                break;
                            }
                        }
                        if valid {
                            return Some(StaticHeaderMw {
                                pre: Vec::new(),
                                post: vec![(
                                    "x-powered-by".to_string(),
                                    server_name.unwrap_or_else(|| "Hono".to_string()),
                                )],
                                post_delete: Vec::new(),
                                non_options_only: false,
                                bearer_tokens: Vec::new(),
                                basic_auths: Vec::new(),
                            });
                        }
                    }
                }
                return None;
            }
            // Official `secureHeaders()` and `secureHeaders({ ... })` from `hono/secure-headers`
            if official.secure_headers.contains(name) && call.arguments.len() <= 1 {
                const HEADERS_SPEC: [(&str, &str, &str, bool); 12] = [
                    ("crossOriginEmbedderPolicy", "cross-origin-embedder-policy", "require-corp", false),
                    ("crossOriginResourcePolicy", "cross-origin-resource-policy", "same-origin", true),
                    ("crossOriginOpenerPolicy", "cross-origin-opener-policy", "same-origin", true),
                    ("originAgentCluster", "origin-agent-cluster", "?1", true),
                    ("referrerPolicy", "referrer-policy", "no-referrer", true),
                    ("strictTransportSecurity", "strict-transport-security", "max-age=15552000; includeSubDomains", true),
                    ("xContentTypeOptions", "x-content-type-options", "nosniff", true),
                    ("xDnsPrefetchControl", "x-dns-prefetch-control", "off", true),
                    ("xDownloadOptions", "x-download-options", "noopen", true),
                    ("xFrameOptions", "x-frame-options", "SAMEORIGIN", true),
                    ("xPermittedCrossDomainPolicies", "x-permitted-cross-domain-policies", "none", true),
                    ("xXssProtection", "x-xss-protection", "0", true),
                ];
                let mut hdr_vals: Vec<Option<String>> = HEADERS_SPEC
                    .iter()
                    .map(|(_, _, def_val, enabled)| {
                        if *enabled {
                            Some((*def_val).to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                let mut remove_powered_by = true;
                let mut csp: Option<String> = None;
                let mut csp_ro: Option<String> = None;
                let mut valid = true;

                if call.arguments.len() == 1 {
                    if let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    {
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                valid = false;
                                break;
                            };
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => {
                                    valid = false;
                                    break;
                                }
                            };
                            if let Some(idx) =
                                HEADERS_SPEC.iter().position(|(opt, _, _, _)| *opt == key)
                            {
                                match &p.value {
                                    Expression::BooleanLiteral(b) => {
                                        hdr_vals[idx] = if b.value {
                                            Some(HEADERS_SPEC[idx].2.to_string())
                                        } else {
                                            None
                                        };
                                    }
                                    Expression::StringLiteral(s) => {
                                        if let Some(v) = s.value.as_str() {
                                            hdr_vals[idx] = Some(v.to_string());
                                        } else {
                                            valid = false;
                                            break;
                                        }
                                    }
                                    _ => {
                                        valid = false;
                                        break;
                                    }
                                }
                            } else if key == "removePoweredBy" {
                                if let Expression::BooleanLiteral(b) = &p.value {
                                    remove_powered_by = b.value;
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else if key == "overwrite" {
                                if !matches!(&p.value, Expression::BooleanLiteral(b) if b.value) {
                                    valid = false;
                                    break;
                                }
                            } else if key == "contentSecurityPolicy" {
                                if let Expression::ObjectExpression(csp_obj) = &p.value {
                                    if let Some(val) = parse_static_csp_object(csp_obj) {
                                        csp = Some(val);
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else if key == "contentSecurityPolicyReportOnly" {
                                if let Expression::ObjectExpression(csp_obj) = &p.value {
                                    if let Some(val) = parse_static_csp_object(csp_obj) {
                                        csp_ro = Some(val);
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else {
                                valid = false;
                                break;
                            }
                        }
                    } else {
                        valid = false;
                    }
                }
                if valid {
                    let mut post = Vec::new();
                    for (idx, val_opt) in hdr_vals.into_iter().enumerate() {
                        if let Some(v) = val_opt {
                            post.push((HEADERS_SPEC[idx].1.to_string(), v));
                        }
                    }
                    if let Some(v) = csp {
                        post.push(("content-security-policy".to_string(), v));
                    }
                    if let Some(v) = csp_ro {
                        post.push(("content-security-policy-report-only".to_string(), v));
                    }
                    return Some(StaticHeaderMw {
                        pre: Vec::new(),
                        post,
                        post_delete: if remove_powered_by {
                            vec!["x-powered-by".into()]
                        } else {
                            Vec::new()
                        },
                        non_options_only: false,
                        bearer_tokens: Vec::new(),
                        basic_auths: Vec::new(),
                    });
                }
                return None;
            }
            // Optimization 23 & 38: Official `cors()` / `cors({ origin: "..." })` from `hono/cors` fuses on non-OPTIONS routes
            if official.cors.contains(name) {
                if call.arguments.is_empty() {
                    return Some(StaticHeaderMw {
                        pre: vec![("access-control-allow-origin".into(), "*".into())],
                        post: Vec::new(),
                        post_delete: Vec::new(),
                        non_options_only: true,
                        bearer_tokens: Vec::new(),
                        basic_auths: Vec::new(),
                    });
                }
                if call.arguments.len() == 1 {
                    if let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    {
                        if obj.properties.len() == 1 {
                            if let ObjectPropertyKind::ObjectProperty(p) = &obj.properties[0] {
                                let key = match &p.key {
                                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                    PropertyKey::StaticStringLiteral(s)
                                    | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                    _ => "",
                                };
                                if key == "origin" {
                                    if let Expression::StringLiteral(s) = &p.value {
                                        if let Some(origin) = s.value.as_str() {
                                            let mut pre = vec![(
                                                "access-control-allow-origin".into(),
                                                origin.to_string(),
                                            )];
                                            if origin != "*" {
                                                pre.push(("vary".into(), "Origin".into()));
                                            }
                                            return Some(StaticHeaderMw {
                                                pre,
                                                post: Vec::new(),
                                                post_delete: Vec::new(),
                                                non_options_only: true,
                                                bearer_tokens: Vec::new(),
                                                basic_auths: Vec::new(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                return None;
            }
            // Optimization 45: Official `bearerAuth({ token: "..." })` from `hono/bearer-auth`
            if official.bearer_auth.contains(name) && call.arguments.len() == 1 {
                if let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression() {
                    if obj.properties.len() == 1 {
                        if let ObjectPropertyKind::ObjectProperty(p) = &obj.properties[0] {
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => "",
                            };
                            if key == "token" {
                                if let Expression::StringLiteral(s) = &p.value {
                                    if let Some(tok) = s.value.as_str() {
                                        return Some(StaticHeaderMw {
                                            pre: Vec::new(),
                                            post: Vec::new(),
                                            post_delete: Vec::new(),
                                            non_options_only: false,
                                            bearer_tokens: vec![tok.to_string()],
                                            basic_auths: Vec::new(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                return None;
            }
            // Round 13: Official `basicAuth({ username, password, realm?, invalidUserMessage? })` from `hono/basic-auth`
            if official.basic_auth.contains(name) && call.arguments.len() == 1 {
                if let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression() {
                    let mut username: Option<String> = None;
                    let mut password: Option<String> = None;
                    let mut realm: Option<String> = None;
                    let mut invalid_message: Option<String> = None;
                    let mut valid = true;
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            valid = false;
                            break;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str().unwrap_or("")
                            }
                            _ => {
                                valid = false;
                                break;
                            }
                        };
                        let Expression::StringLiteral(s) = &p.value else {
                            valid = false;
                            break;
                        };
                        let Some(val) = s.value.as_str() else {
                            valid = false;
                            break;
                        };
                        match key {
                            "username" => username = Some(val.to_string()),
                            "password" => password = Some(val.to_string()),
                            "realm" => realm = Some(val.to_string()),
                            "invalidUserMessage" => invalid_message = Some(val.to_string()),
                            _ => {
                                valid = false;
                                break;
                            }
                        }
                    }
                    if valid {
                        if let (Some(u), Some(p)) = (username, password) {
                            let expected_b64 = encode_base64(format!("{u}:{p}").as_bytes());
                            return Some(StaticHeaderMw {
                                pre: Vec::new(),
                                post: Vec::new(),
                                post_delete: Vec::new(),
                                non_options_only: false,
                                bearer_tokens: Vec::new(),
                                basic_auths: vec![BasicAuthGuard {
                                    expected_b64,
                                    realm: realm.unwrap_or_else(|| "Secure Area".to_string()),
                                    invalid_message: invalid_message
                                        .unwrap_or_else(|| "Unauthorized".to_string()),
                                }],
                            });
                        }
                    }
                }
                return None;
            }
        }
        return None;
    }

    let Expression::ArrowFunctionExpression(arrow) = expr else {
        return None;
    };
    if arrow.params.items.len() != 2 {
        return None;
    }
    let ArrowFunctionBody::FunctionBody(body) = &arrow.body else {
        return None;
    };
    let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
        return None;
    };
    let BindingPattern::BindingIdentifier(next_id) = &arrow.params.items[1].pattern else {
        return None;
    };
    let c_name = c_id.name.as_str();
    let next_name = next_id.name.as_str();

    let mut pre = Vec::new();
    let mut post = Vec::new();
    let mut seen_next = false;

    for s in &body.statements {
        let Statement::ExpressionStatement(es) = s else {
            return None;
        };
        match &es.expression {
            Expression::AwaitExpression(aw) => {
                if seen_next {
                    return None;
                }
                let Expression::CallExpression(call) = &aw.argument else {
                    return None;
                };
                let Expression::Identifier(id) = &call.callee else {
                    return None;
                };
                if id.name.as_str() != next_name || !call.arguments.is_empty() {
                    return None;
                }
                seen_next = true;
            }
            Expression::CallExpression(call) => {
                let Expression::StaticMemberExpression(mem) = &call.callee else {
                    return None;
                };
                let Expression::Identifier(obj) = &mem.object else {
                    return None;
                };
                if obj.name.as_str() != c_name
                    || mem.property.name.as_str() != "header"
                    || call.arguments.len() != 2
                {
                    return None;
                }
                let Some(Expression::StringLiteral(k)) = call.arguments[0].as_expression() else {
                    return None;
                };
                let Some(Expression::StringLiteral(v)) = call.arguments[1].as_expression() else {
                    return None;
                };
                let pair = (k.value.as_str()?.to_string(), v.value.as_str()?.to_string());
                if seen_next {
                    post.push(pair);
                } else {
                    pre.push(pair);
                }
            }
            _ => return None,
        }
    }

    if !seen_next {
        return None;
    }
    Some(StaticHeaderMw {
        pre,
        post,
        post_delete: Vec::new(),
        non_options_only: false,
        bearer_tokens: Vec::new(),
        basic_auths: Vec::new(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InlineKind {
    Text,
    Json,
    Html,
    Body,
    RedirectStatic(String),
    RedirectDynamic,
}

#[derive(Debug, Clone)]
struct EarlyReturn {
    cond: String,
    res: InlineResponse,
}

#[derive(Debug, Clone)]
struct InlineResponse {
    kind: InlineKind,
    body_expr: String,
    status: u16,
    extra_headers: Vec<(String, String)>,
    preamble: Vec<String>,
    early_returns: Vec<EarlyReturn>,
    has_user_call: bool,
    is_async: bool,
}

fn is_safe_binding_pattern(pat: &oxc_ast::ast::BindingPattern<'_>, c_name: &str) -> bool {
    use oxc_ast::ast::{ArrayPatternElement, BindingPattern, PropertyKey};
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            let name = id.name.as_str();
            name != c_name
                && !name.starts_with("__")
                && !matches!(
                    name,
                    "pathname" | "method" | "request" | "env" | "executionCtx"
                )
        }
        BindingPattern::ObjectPattern(obj) => {
            obj.properties.iter().all(|p| {
                matches!(
                    &p.key,
                    PropertyKey::StaticIdentifier(_)
                        | PropertyKey::StaticStringLiteral(_)
                        | PropertyKey::StringLiteral(_)
                ) && is_safe_binding_pattern(&p.value, c_name)
            }) && obj
                .rest
                .as_ref()
                .is_none_or(|r| is_safe_binding_pattern(&r.argument, c_name))
        }
        BindingPattern::ArrayPattern(arr) => {
            arr.elements.iter().all(|el| match el {
                ArrayPatternElement::Elision(_) => true,
                ArrayPatternElement::BindingIdentifier(id) => {
                    let name = id.name.as_str();
                    name != c_name
                        && !name.starts_with("__")
                        && !matches!(
                            name,
                            "pathname" | "method" | "request" | "env" | "executionCtx"
                        )
                }
                ArrayPatternElement::ObjectPattern(o) => {
                    o.properties.iter().all(|p| {
                        matches!(
                            &p.key,
                            PropertyKey::StaticIdentifier(_)
                                | PropertyKey::StaticStringLiteral(_)
                                | PropertyKey::StringLiteral(_)
                        ) && is_safe_binding_pattern(&p.value, c_name)
                    }) && o
                        .rest
                        .as_ref()
                        .is_none_or(|r| is_safe_binding_pattern(&r.argument, c_name))
                }
                ArrayPatternElement::ArrayPattern(_) | ArrayPatternElement::AssignmentPattern(_) => {
                    false
                }
            }) && arr
                .rest
                .as_ref()
                .is_none_or(|r| is_safe_binding_pattern(&r.argument, c_name))
        }
        BindingPattern::AssignmentPattern(ap) => {
            is_safe_binding_pattern(&ap.left, c_name)
                && matches!(
                    &ap.right,
                    oxc_ast::ast::Expression::StringLiteral(_)
                        | oxc_ast::ast::Expression::NumericLiteral(_)
                        | oxc_ast::ast::Expression::BooleanLiteral(_)
                        | oxc_ast::ast::Expression::NullLiteral(_)
                )
        }
    }
}

fn parse_static_headers_arg(arg: &oxc_ast::ast::Argument<'_>) -> Option<Vec<(String, String)>> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
        return None;
    };
    let mut out = Vec::with_capacity(obj.properties.len());
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        if p.shorthand {
            return None;
        }
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str()?,
            _ => return None,
        };
        let Expression::StringLiteral(v) = &p.value else {
            return None;
        };
        out.push((key.to_ascii_lowercase(), v.value.as_str()?.to_string()));
    }
    Some(out)
}

/// Optimization 11: Inline `%` fast check around `__pyris_decode(__sN)` so non-encoded
/// dynamic params avoid a JS function call frame on the hot path.
fn inline_fast_decode_calls(src: &str) -> String {
    const PAT: &str = "__pyris_decode(";
    let mut out = String::with_capacity(src.len() + 32);
    let mut rest = src;
    while let Some(idx) = rest.find(PAT) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + PAT.len()..];
        if let Some(close) = after.find(')') {
            let arg = &after[..close];
            if arg.starts_with("__s")
                && arg.len() > 3
                && arg[3..].bytes().all(|b| b.is_ascii_digit())
            {
                out.push_str(&format!(
                    "({arg}.indexOf(\"%\") === -1 ? {arg} : __pyris_decode({arg}))"
                ));
                rest = &after[close + 1..];
                continue;
            }
        }
        out.push_str(PAT);
        rest = after;
    }
    out.push_str(rest);
    out
}

fn parse_static_status_arg(arg: &oxc_ast::ast::Argument<'_>) -> Option<u16> {
    use oxc_ast::ast::Expression;
    if let Some(Expression::NumericLiteral(n)) = arg.as_expression() {
        let v = n.value;
        if v.fract() == 0.0 && (100.0..=599.0).contains(&v) {
            return Some(v as u16);
        }
    }
    None
}

fn parse_static_response_init(
    arg: &oxc_ast::ast::Argument<'_>,
) -> Option<(u16, Vec<(String, String)>)> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
        return None;
    };
    let mut status = 200u16;
    let mut headers = Vec::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        if p.shorthand {
            return None;
        }
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        match key {
            "status" => {
                if let Expression::NumericLiteral(n) = &p.value {
                    let v = n.value;
                    if v.fract() == 0.0 && (100.0..=599.0).contains(&v) {
                        status = v as u16;
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            }
            "headers" => {
                let Expression::ObjectExpression(hobj) = &p.value else {
                    return None;
                };
                for hprop in &hobj.properties {
                    let ObjectPropertyKind::ObjectProperty(hp) = hprop else {
                        return None;
                    };
                    if hp.shorthand {
                        return None;
                    }
                    let hkey = match &hp.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                            s.value.as_str()?
                        }
                        _ => return None,
                    };
                    let Expression::StringLiteral(hv) = &hp.value else {
                        return None;
                    };
                    headers.push((hkey.to_ascii_lowercase(), hv.value.as_str()?.to_string()));
                }
            }
            _ => return None,
        }
    }
    Some((status, headers))
}

#[allow(clippy::too_many_arguments)]
fn parse_inline_return_expr<'a>(
    ret_expr: &'a oxc_ast::ast::Expression<'a>,
    c_name: &str,
    params: &[TrieParam],
    wrapped: &str,
    pre_status: Option<u16>,
    mut extra_headers: Vec<(String, String)>,
    mut const_bindings: Vec<(String, String)>,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    allow_await: bool,
    has_early_returns: bool,
) -> Option<InlineResponse> {
    use oxc_ast::ast::Expression;

    // Optimization 48: Support `new Response(body, init?)` and `Response.json(data, init?)`
    if let Expression::NewExpression(ne) = ret_expr {
        if matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str() == "Response")
            && ne.arguments.len() <= 2
            && const_bindings.is_empty()
        {
            let mut status = pre_status.unwrap_or(200);
            if ne.arguments.len() == 2 {
                let (st, hdrs) = parse_static_response_init(&ne.arguments[1])?;
                status = st;
                extra_headers.extend(hdrs);
            }
            let body_expr = if ne.arguments.is_empty() {
                "null".to_string()
            } else {
                let arg_expr = ne.arguments[0].as_expression()?;
                let mut replacements = Vec::new();
                if !collect_ctx_replacements(
                    arg_expr,
                    c_name,
                    params,
                    &mut replacements,
                    has_user_call,
                    allow_await,
                ) {
                    return None;
                }
                inline_fast_decode_calls(&apply_span_replacements(
                    wrapped,
                    arg_expr.span(),
                    replacements,
                )?)
            };
            return Some(InlineResponse {
                kind: InlineKind::Body,
                body_expr,
                status,
                extra_headers,
                preamble: Vec::new(),
                early_returns: Vec::new(),
                has_user_call: *has_user_call,
                is_async: false,
            });
        }
    }

    let Expression::CallExpression(call) = ret_expr else {
        return None;
    };
    let Expression::StaticMemberExpression(mem) = &call.callee else {
        return None;
    };
    let Expression::Identifier(obj) = &mem.object else {
        return None;
    };

    if obj.name.as_str() == "Response"
        && mem.property.name.as_str() == "json"
        && (1..=2).contains(&call.arguments.len())
        && const_bindings.is_empty()
    {
        let mut status = pre_status.unwrap_or(200);
        if call.arguments.len() == 2 {
            let (st, hdrs) = parse_static_response_init(&call.arguments[1])?;
            status = st;
            extra_headers.extend(hdrs);
        }
        let arg_expr = call.arguments[0].as_expression()?;
        let mut replacements = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            c_name,
            params,
            &mut replacements,
            has_user_call,
            allow_await,
        ) {
            return None;
        }
        let rewritten = apply_span_replacements(wrapped, arg_expr.span(), replacements)?;
        let safe_raw_vars: HashSet<&str> = params
            .iter()
            .filter(|p| p.safe_raw)
            .map(|p| p.expr.as_str())
            .collect();
        let body = if let Some(pre_serialized) = try_pre_serialize_json_expr(&rewritten) {
            format!("{pre_serialized:?}")
        } else if let Some(fast_tpl) = try_compile_fast_json_template(&rewritten, &safe_raw_vars) {
            inline_fast_decode_calls(&fast_tpl)
        } else {
            format!("JSON.stringify({})", inline_fast_decode_calls(&rewritten))
        };
        return Some(InlineResponse {
            kind: InlineKind::Json,
            body_expr: body,
            status,
            extra_headers,
            preamble: Vec::new(),
            early_returns: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        });
    }

    if obj.name.as_str() != c_name || call.arguments.is_empty() || call.arguments.len() > 3 {
        return None;
    }
    let method_name = mem.property.name.as_str();
    if method_name == "redirect" && call.arguments.len() > 2 {
        return None;
    }
    let is_fused_render =
        method_name == "render" && renderer_mw.is_some() && call.arguments.len() <= 2;
    let status = if method_name == "render" {
        if !is_fused_render {
            return None;
        }
        pre_status.unwrap_or(200)
    } else if call.arguments.len() >= 2 {
        parse_static_status_arg(&call.arguments[1])?
    } else if method_name == "redirect" {
        302
    } else {
        pre_status.unwrap_or(200)
    };
    // Optimization 22: Support 3rd-argument static headers object `c.json(body, 202, { "x-k": "v" })`
    if !is_fused_render && call.arguments.len() == 3 {
        let arg_hdrs = parse_static_headers_arg(&call.arguments[2])?;
        extra_headers.extend(arg_hdrs);
    }
    let arg_expr = call.arguments[0].as_expression()?;

    if method_name == "redirect" {
        if const_bindings.is_empty() {
            if let Expression::StringLiteral(s) = arg_expr {
                let loc = s.value.as_str()?.to_string();
                return Some(InlineResponse {
                    kind: InlineKind::RedirectStatic(loc),
                    body_expr: "null".to_string(),
                    status,
                    extra_headers,
                    preamble: Vec::new(),
                    early_returns: Vec::new(),
                    has_user_call: *has_user_call,
                    is_async: false,
                });
            }
        }
        if !extra_headers.is_empty() {
            return None;
        }
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            c_name,
            params,
            &mut replacements,
            has_user_call,
            allow_await,
        ) {
            return None;
        }
        let rewritten = inline_fast_decode_calls(&apply_span_replacements(
            wrapped,
            arg_expr.span(),
            replacements,
        )?);
        let preamble = const_bindings
            .into_iter()
            .map(|(k, v)| format!("const {k} = {};", inline_fast_decode_calls(&v)))
            .collect();
        return Some(InlineResponse {
            kind: InlineKind::RedirectDynamic,
            body_expr: rewritten,
            status,
            extra_headers: Vec::new(),
            preamble,
            early_returns: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        });
    }

    let kind = match method_name {
        "text" => InlineKind::Text,
        "json" => InlineKind::Json,
        "html" => InlineKind::Html,
        "body" => InlineKind::Body,
        "render" if is_fused_render => InlineKind::Html,
        _ => return None,
    };

    // If there is a single `const x = <expr>; return c.xxx(x);` (with no early returns),
    // fold `x` directly into arg so Fast-JSON template & constant pre-serialization still trigger!
    let (rewritten, preamble): (String, Vec<String>) = if !has_early_returns
        && const_bindings.len() == 1
        && matches!(arg_expr, Expression::Identifier(id) if id.name.as_str() == const_bindings[0].0)
    {
        (const_bindings.remove(0).1, Vec::new())
    } else {
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            c_name,
            params,
            &mut replacements,
            has_user_call,
            allow_await,
        ) {
            return None;
        }
        let rw = apply_span_replacements(wrapped, arg_expr.span(), replacements)?;
        let pre = const_bindings
            .into_iter()
            .map(|(k, v)| format!("const {k} = {};", inline_fast_decode_calls(&v)))
            .collect();
        (rw, pre)
    };

    match kind {
        InlineKind::Text | InlineKind::Body => Some(InlineResponse {
            kind,
            body_expr: inline_fast_decode_calls(&rewritten),
            status,
            extra_headers,
            preamble,
            early_returns: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        }),
        InlineKind::Json => {
            let safe_raw_vars: HashSet<&str> = params
                .iter()
                .filter(|p| p.safe_raw)
                .map(|p| p.expr.as_str())
                .collect();
            let body = if let Some(pre_serialized) = try_pre_serialize_json_expr(&rewritten) {
                format!("{pre_serialized:?}")
            } else if let Some(fast_tpl) =
                try_compile_fast_json_template(&rewritten, &safe_raw_vars)
            {
                inline_fast_decode_calls(&fast_tpl)
            } else {
                format!("JSON.stringify({})", inline_fast_decode_calls(&rewritten))
            };
            Some(InlineResponse {
                kind,
                body_expr: body,
                status,
                extra_headers,
                preamble,
                early_returns: Vec::new(),
                has_user_call: *has_user_call,
                is_async: false,
            })
        }
        InlineKind::Html => {
            use oxc_ast::ast::{ObjectPropertyKind, PropertyKey};
            let safe_raw_vars: HashSet<&str> = params
                .iter()
                .filter(|p| p.safe_raw)
                .map(|p| p.expr.as_str())
                .collect();
            if is_fused_render {
                let renderer = renderer_mw?;
                let mut extra_render_props: HashMap<String, String> = HashMap::new();
                if call.arguments.len() == 2 {
                    let Some(Expression::ObjectExpression(pobj)) = call.arguments[1].as_expression()
                    else {
                        return None;
                    };
                    for prop in &pobj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str().to_string(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str()?.to_string()
                            }
                            _ => return None,
                        };
                        let mut p_reps = Vec::new();
                        if !collect_ctx_replacements(
                            &p.value,
                            c_name,
                            params,
                            &mut p_reps,
                            has_user_call,
                            allow_await,
                        ) {
                            return None;
                        }
                        let val_js = apply_span_replacements(wrapped, p.value.span(), p_reps)?;
                        extra_render_props.insert(key, val_js);
                    }
                }
                let body_html = if let Some(compiled) =
                    jsx_aot::compile_jsx_expr(&rewritten, jsx_ctx, &safe_raw_vars)
                {
                    compiled
                } else {
                    let t = rewritten.trim();
                    if t.starts_with('"') || t.starts_with('\'') {
                        jsx_aot::CompiledHtml::from_static_js_literal(t.to_string())
                    } else {
                        return None;
                    }
                };
                let fused =
                    renderer.fuse_with_body(&body_html, &extra_render_props, jsx_ctx, &safe_raw_vars)?;
                let user_call = fused.has_user_call || (!preamble.is_empty() && *has_user_call);
                return Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&fused.js_expr),
                    status,
                    extra_headers,
                    preamble,
                    early_returns: Vec::new(),
                    has_user_call: user_call,
                    is_async: fused.is_async,
                });
            }
            // Optimization 51 (Round 8-9): AOT-compile `hono/jsx` trees inside `c.html(<JSX>)`
            if let Some(compiled) = jsx_aot::compile_jsx_expr(&rewritten, jsx_ctx, &safe_raw_vars) {
                let user_call = compiled.has_user_call || (!preamble.is_empty() && *has_user_call);
                return Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&compiled.js_expr),
                    status,
                    extra_headers,
                    preamble,
                    early_returns: Vec::new(),
                    has_user_call: user_call,
                    is_async: compiled.is_async,
                });
            }
            // Optimization 30: Allow arbitrary safe string expressions in `c.html(...)`
            // (Skip JSX/Promise-like expressions by requiring non-async safe expressions)
            let t = rewritten.trim();
            if t.starts_with('"')
                || t.starts_with('\'')
                || t.starts_with('`')
                || !*has_user_call
            {
                Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&rewritten),
                    status,
                    extra_headers,
                    preamble,
                    early_returns: Vec::new(),
                    has_user_call: *has_user_call,
                    is_async: false,
                })
            } else {
                None
            }
        }
        InlineKind::RedirectStatic(_) | InlineKind::RedirectDynamic => unreachable!(),
    }
}

/// AST-verified zero-context inlining for dynamic (and static) handlers, including
/// single-expression arrows, FunctionExpressions (#44), and multi-statement blocks with
/// leading `const` declarations, `c.status`/`c.header`, and early-return `if` guards (#43).
fn try_inline_dynamic_parts_with_jsx(
    js_code: &str,
    params: &[TrieParam],
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
) -> Option<InlineResponse> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, Statement, VariableDeclarationKind,
    };

    let wrapped = format!("({js_code});");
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
    let (is_async, c_name, arrow_expr_opt, func_body_opt) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.params.items.len() > 1 {
                return None;
            }
            let c_name = if arrow.params.items.is_empty() {
                "__pyris_no_ctx"
            } else {
                let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
                    return None;
                };
                c_id.name.as_str()
            };
            match &arrow.body {
                ArrowFunctionBody::FunctionBody(body) => (arrow.r#async, c_name, None, Some(&**body)),
                _ => (arrow.r#async, c_name, arrow.body.as_expression(), None),
            }
        }
        // Optimization 44: Support `function(c) { ... }` and `async function(c) { ... }` handlers
        Expression::FunctionExpression(func) => {
            if func.r#generator || func.params.items.len() > 1 {
                return None;
            }
            let c_name = if func.params.items.is_empty() {
                "__pyris_no_ctx"
            } else {
                let BindingPattern::BindingIdentifier(c_id) = &func.params.items[0].pattern else {
                    return None;
                };
                c_id.name.as_str()
            };
            (func.r#async, c_name, None, func.body.as_deref())
        }
        _ => return None,
    };

    let mut has_user_call = false;
    let mut const_bindings: Vec<(String, String)> = Vec::new();
    let mut pre_status: Option<u16> = None;
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    let mut early_returns: Vec<EarlyReturn> = Vec::new();

    let ret_expr = if let Some(e) = arrow_expr_opt {
        e
    } else if let Some(body) = func_body_opt {
        if body.statements.is_empty() {
            return None;
        }
        // Optimization 15, 21 & 43 + Round 13: Support leading `const x = <safe_expr>;`
        // (including destructuring patterns), `c.status(N);`, `c.header("k", "v");`,
        // and early-return `if (<cond>) return c.xxx(...);`
        for stmt in &body.statements[..body.statements.len() - 1] {
            match stmt {
                Statement::VariableDeclaration(vd) => {
                    if vd.kind != VariableDeclarationKind::Const || !early_returns.is_empty() {
                        return None;
                    }
                    for decl in &vd.declarations {
                        if !is_safe_binding_pattern(&decl.id, c_name) {
                            return None;
                        }
                        let lhs_span = decl.id.span();
                        let lhs_src = wrapped.get(lhs_span.start as usize..lhs_span.end as usize)?;
                        let init_expr = decl.init.as_ref()?;
                        let mut reps = Vec::new();
                        if !collect_ctx_replacements(
                            init_expr,
                            c_name,
                            params,
                            &mut reps,
                            &mut has_user_call,
                            is_async,
                        ) {
                            return None;
                        }
                        let rewritten_init =
                            apply_span_replacements(&wrapped, init_expr.span(), reps)?;
                        const_bindings.push((lhs_src.to_string(), rewritten_init));
                    }
                }
                Statement::ExpressionStatement(es) => {
                    let Expression::CallExpression(call) = &es.expression else {
                        return None;
                    };
                    let Expression::StaticMemberExpression(mem) = &call.callee else {
                        return None;
                    };
                    let Expression::Identifier(obj) = &mem.object else {
                        return None;
                    };
                    if obj.name.as_str() != c_name {
                        return None;
                    }
                    match mem.property.name.as_str() {
                        "status" if call.arguments.len() == 1 => {
                            pre_status = Some(parse_static_status_arg(&call.arguments[0])?);
                        }
                        "header" if call.arguments.len() == 2 => {
                            let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            else {
                                return None;
                            };
                            let Some(Expression::StringLiteral(v)) =
                                call.arguments[1].as_expression()
                            else {
                                return None;
                            };
                            extra_headers.push((
                                k.value.as_str()?.to_ascii_lowercase(),
                                v.value.as_str()?.to_string(),
                            ));
                        }
                        _ => return None,
                    }
                }
                // Optimization 43: Early-return `if (<safe_cond>) return c.xxx(...)`
                Statement::IfStatement(if_stmt) if if_stmt.alternate.is_none() => {
                    let er_expr = match &if_stmt.consequent {
                        Statement::ReturnStatement(rs) => rs.argument.as_ref()?,
                        Statement::BlockStatement(blk) if blk.body.len() == 1 => {
                            let Statement::ReturnStatement(rs) = &blk.body[0] else {
                                return None;
                            };
                            rs.argument.as_ref()?
                        }
                        _ => return None,
                    };
                    let mut cond_reps = Vec::new();
                    if !collect_ctx_replacements(
                        &if_stmt.test,
                        c_name,
                        params,
                        &mut cond_reps,
                        &mut has_user_call,
                        is_async,
                    ) {
                        return None;
                    }
                    let cond_js = inline_fast_decode_calls(&apply_span_replacements(
                        &wrapped,
                        if_stmt.test.span(),
                        cond_reps,
                    )?);
                    let er_res = parse_inline_return_expr(
                        er_expr,
                        c_name,
                        params,
                        &wrapped,
                        pre_status,
                        extra_headers.clone(),
                        Vec::new(),
                        &mut has_user_call,
                        jsx_ctx,
                        renderer_mw,
                        is_async,
                        false,
                    )?;
                    if matches!(er_res.kind, InlineKind::RedirectDynamic) {
                        return None;
                    }
                    early_returns.push(EarlyReturn {
                        cond: cond_js,
                        res: er_res,
                    });
                }
                _ => return None,
            }
        }
        match body.statements.last()? {
            Statement::ExpressionStatement(es) if body.statements.len() == 1 => &es.expression,
            Statement::ReturnStatement(rs) => rs.argument.as_ref()?,
            _ => return None,
        }
    } else {
        return None;
    };

    let has_early_returns = !early_returns.is_empty();
    let mut res = parse_inline_return_expr(
        ret_expr,
        c_name,
        params,
        &wrapped,
        pre_status,
        extra_headers,
        const_bindings,
        &mut has_user_call,
        jsx_ctx,
        renderer_mw,
        is_async,
        has_early_returns,
    )?;
    let er_has_user = early_returns.iter().any(|e| e.res.has_user_call);
    let er_is_async = early_returns.iter().any(|e| e.res.is_async);
    res.early_returns = early_returns;
    res.has_user_call = res.has_user_call || er_has_user;
    res.is_async = is_async || res.is_async || er_is_async;
    if res.early_returns.is_empty() && matches!(res.kind, InlineKind::Html | InlineKind::Text | InlineKind::Json) {
        optimize_inlined_body(&mut res.body_expr, &mut res.preamble);
    }
    Some(res)
}

/// Round 10: Inline top-level `__pyris_hmap(...)` calls into zero-closure `for` loops
/// and hoist repeated `__pyris_hesc_dec(__sN)` / inline-decoded param expressions via CSE.
fn optimize_inlined_body(body_expr: &mut String, preamble: &mut Vec<String>) {
    // Pass A: Inline unconditional `__pyris_hmap(ARR, (p0[, p1]) => BODY)` in `+`-concat chains
    if body_expr.contains("__pyris_hmap(") {
        inline_top_level_hmap_loops(body_expr, preamble);
    }

    // Pass B: CSE hoist repeated `__pyris_hesc_dec(__sN)` (2+ occurrences)
    if body_expr.contains("__pyris_hesc_dec(__s") {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let bytes = body_expr.as_bytes();
        let needle = b"__pyris_hesc_dec(__s";
        let mut pos = 0;
        while let Some(rel) = body_expr[pos..].find("__pyris_hesc_dec(__s") {
            let start = pos + rel;
            let num_start = start + needle.len();
            let mut end = num_start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > num_start && end < bytes.len() && bytes[end] == b')' {
                let var_num = &body_expr[num_start..end];
                *counts.entry(var_num.to_string()).or_insert(0) += 1;
                pos = end + 1;
            } else {
                pos = start + needle.len();
            }
        }
        for (var_num, cnt) in counts {
            if cnt >= 2 {
                let call = format!("__pyris_hesc_dec(__s{var_num})");
                let hoisted = format!("__hd{var_num}");
                preamble.push(format!("const {hoisted} = {call};"));
                *body_expr = body_expr.replace(&call, &hoisted);
            }
        }
    }

    // Pass C: CSE hoist repeated `(__sN.indexOf("%") === -1 ? __sN : __pyris_decode(__sN))` (2+ occurrences)
    if body_expr.contains(".indexOf(\"%\") === -1 ? __s") {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let bytes = body_expr.as_bytes();
        let mut pos = 0;
        while let Some(rel) = body_expr[pos..].find("(__s") {
            let start = pos + rel;
            let num_start = start + 4;
            let mut end = num_start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > num_start {
                let var_num = &body_expr[num_start..end];
                let full = format!(
                    "(__s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num}))"
                );
                if body_expr[start..].starts_with(&full) {
                    *counts.entry(var_num.to_string()).or_insert(0) += 1;
                    pos = start + full.len();
                    continue;
                }
            }
            pos = start + 4;
        }
        for (var_num, cnt) in counts {
            if cnt >= 2 {
                let full = format!(
                    "(__s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num}))"
                );
                let hoisted = format!("__dp{var_num}");
                preamble.push(format!(
                    "const {hoisted} = __s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num});"
                ));
                *body_expr = body_expr.replace(&full, &hoisted);
            }
        }
    }
}

fn inline_top_level_hmap_loops(body_expr: &mut String, preamble: &mut Vec<String>) {
    use oxc_ast::ast::{ArrowFunctionBody, BinaryOperator, BindingPattern, Expression, Statement};
    use oxc_span::GetSpan;

    let wrapped = format!("({body_expr});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return;
    };

    fn collect_hmap_in_add<'a>(
        expr: &'a Expression<'a>,
        wrapped: &str,
        out: &mut Vec<(usize, usize, String, Vec<String>, String)>,
    ) {
        match expr {
            Expression::ParenthesizedExpression(p) => collect_hmap_in_add(&p.expression, wrapped, out),
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                collect_hmap_in_add(&b.left, wrapped, out);
                collect_hmap_in_add(&b.right, wrapped, out);
            }
            Expression::CallExpression(call) => {
                if !matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "__pyris_hmap")
                    || call.arguments.len() != 2
                {
                    return;
                }
                let Some(arr_expr) = call.arguments[0].as_expression() else {
                    return;
                };
                let Some(cb_expr) = call.arguments[1].as_expression() else {
                    return;
                };
                let mut cb = cb_expr;
                while let Expression::ParenthesizedExpression(p) = cb {
                    cb = &p.expression;
                }
                let Expression::ArrowFunctionExpression(arrow) = cb else {
                    return;
                };
                if arrow.r#async || arrow.params.rest.is_some() || arrow.params.items.len() > 2 {
                    return;
                }
                let mut pnames = Vec::with_capacity(arrow.params.items.len());
                for item in &arrow.params.items {
                    let BindingPattern::BindingIdentifier(id) = &item.pattern else {
                        return;
                    };
                    pnames.push(id.name.as_str().to_string());
                }
                let body_node = match &arrow.body {
                    ArrowFunctionBody::FunctionBody(fb) => {
                        if fb.statements.len() != 1 {
                            return;
                        }
                        let Statement::ReturnStatement(r) = &fb.statements[0] else {
                            return;
                        };
                        let Some(arg) = r.argument.as_ref() else {
                            return;
                        };
                        arg
                    }
                    other => {
                        let Some(e) = other.as_expression() else {
                            return;
                        };
                        e
                    }
                };
                let cspan = call.span();
                let aspan = arr_expr.span();
                let bspan = body_node.span();
                out.push((
                    cspan.start as usize,
                    cspan.end as usize,
                    wrapped[aspan.start as usize..aspan.end as usize].to_string(),
                    pnames,
                    wrapped[bspan.start as usize..bspan.end as usize].to_string(),
                ));
            }
            _ => {}
        }
    }

    let mut found = Vec::new();
    collect_hmap_in_add(&stmt.expression, &wrapped, &mut found);
    if found.is_empty() {
        return;
    }

    found.sort_by_key(|f| f.0);
    let mut new_expr = String::with_capacity(body_expr.len());
    let mut cursor = 1usize; // skip leading '(' in `wrapped`
    let end_limit = wrapped.len() - 2; // exclude trailing `);`
    for (idx, (start, end, arr_src, pnames, loop_body)) in found.into_iter().enumerate() {
        if start < cursor || end > end_limit {
            return;
        }
        let m_var = format!("__m{idx}");
        let i_var = format!("__i{idx}");
        let a_var = format!("__a{idx}");
        let n_var = format!("__n{idx}");
        let bind_stmt = match pnames.len() {
            0 => String::new(),
            1 => format!("const {} = {a_var}[{i_var}]; ", pnames[0]),
            _ => format!("const {} = {a_var}[{i_var}], {} = {i_var}; ", pnames[0], pnames[1]),
        };
        // Round 11: Fuse a leading static string literal `"<ul ...>" + (__pyris_hmap(...))`
        // directly into `let __m0 = "<ul ...>";` to eliminate an extra rope concatenation.
        let seg = &wrapped[cursor..start];
        let mut init_val = "\"\"".to_string();
        let mut fused_prefix = false;
        if idx == 0 {
            let trimmed = seg.trim();
            if let Some(lit_part) = trimmed.strip_suffix("+ (").or_else(|| trimmed.strip_suffix('+'))
            {
                let lit_trim = lit_part.trim();
                if lit_trim.starts_with('"')
                    && lit_trim.ends_with('"')
                    && lit_trim.len() >= 2
                    && {
                        let b = lit_trim.as_bytes();
                        let mut i = 1;
                        let mut ok = true;
                        while i < b.len() - 1 {
                            if b[i] == b'\\' {
                                i += 2;
                                continue;
                            }
                            if b[i] == b'"' {
                                ok = false;
                                break;
                            }
                            i += 1;
                        }
                        ok
                    }
                {
                    // Also check if `(` was opened before `__pyris_hmap` and closed right after
                    let had_open_paren = trimmed.ends_with("+ (");
                    if !had_open_paren || wrapped[end..end_limit].starts_with(')') {
                        init_val = lit_trim.to_string();
                        fused_prefix = true;
                        new_expr.push_str(&m_var);
                        cursor = if had_open_paren { end + 1 } else { end };
                    }
                }
            }
        }
        preamble.push(format!(
            "let {m_var} = {init_val}; for (let {i_var} = 0, {a_var} = {arr_src}, {n_var} = {a_var}.length; {i_var} < {n_var}; {i_var}++) {{ {bind_stmt}{m_var} += {loop_body}; }}"
        ));
        if !fused_prefix {
            new_expr.push_str(seg);
            new_expr.push_str(&m_var);
            cursor = end;
        }
    }
    new_expr.push_str(&wrapped[cursor..end_limit]);
    *body_expr = new_expr;
}

fn apply_span_replacements(
    wrapped: &str,
    arg_span: oxc_span::Span,
    mut replacements: Vec<(usize, usize, String)>,
) -> Option<String> {
    let arg_start = arg_span.start as usize;
    let arg_end = arg_span.end as usize;
    let mut rewritten = wrapped[arg_start..arg_end].to_string();
    replacements.sort_by(|a, b| b.0.cmp(&a.0));
    for (s, e, rep) in replacements {
        let rel_s = s.checked_sub(arg_start)?;
        let rel_e = e.checked_sub(arg_start)?;
        if rel_e > rewritten.len() {
            return None;
        }
        rewritten.replace_range(rel_s..rel_e, &rep);
    }
    Some(rewritten)
}

fn match_c_param_call<'a>(
    expr: &'a oxc_ast::ast::Expression<'a>,
    c_name: &str,
) -> Option<&'a str> {
    use oxc_ast::ast::Expression;
    let Expression::CallExpression(call) = expr else {
        return None;
    };
    let Expression::StaticMemberExpression(mem) = &call.callee else {
        return None;
    };
    if mem.property.name.as_str() != "param" || call.arguments.len() != 1 {
        return None;
    }
    let is_c_param = match &mem.object {
        Expression::Identifier(id) => id.name.as_str() == c_name,
        Expression::StaticMemberExpression(inner) => {
            inner.property.name.as_str() == "req"
                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
        }
        _ => false,
    };
    if !is_c_param {
        return None;
    }
    if let Some(Expression::StringLiteral(lit)) = call.arguments[0].as_expression() {
        return lit.value.as_str();
    }
    None
}

fn collect_ctx_replacements(
    expr: &oxc_ast::ast::Expression<'_>,
    c_name: &str,
    params: &[TrieParam],
    out: &mut Vec<(usize, usize, String)>,
    has_user_call: &mut bool,
    allow_await: bool,
) -> bool {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, LogicalOperator, ObjectPropertyKind};

    match expr {
        Expression::Identifier(id) => id.name.as_str() != c_name,
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_) => true,
        Expression::ParenthesizedExpression(p) => {
            collect_ctx_replacements(&p.expression, c_name, params, out, has_user_call, allow_await)
        }
        Expression::UnaryExpression(u) => {
            collect_ctx_replacements(&u.argument, c_name, params, out, has_user_call, allow_await)
        }
        Expression::AwaitExpression(aw) if allow_await => {
            *has_user_call = true;
            collect_ctx_replacements(&aw.argument, c_name, params, out, has_user_call, allow_await)
        }
        Expression::BinaryExpression(b) => {
            collect_ctx_replacements(&b.left, c_name, params, out, has_user_call, allow_await)
                && collect_ctx_replacements(
                    &b.right,
                    c_name,
                    params,
                    out,
                    has_user_call,
                    allow_await,
                )
        }
        Expression::LogicalExpression(l) => {
            // Optimization 10: Fold `c.req.param("k") ?? fallback` at compile time
            if l.operator == LogicalOperator::Coalesce {
                if let Some(key) = match_c_param_call(&l.left, c_name) {
                    if let Some(p) = params.iter().rev().find(|p| p.name == key) {
                        // Param is guaranteed present non-empty string -> drop `?? right`
                        let rep = if p.safe_raw {
                            p.expr.clone()
                        } else {
                            format!("__pyris_decode({})", p.expr)
                        };
                        let sp = l.span();
                        out.push((sp.start as usize, sp.end as usize, rep));
                        return true;
                    } else {
                        // Param is guaranteed undefined -> drop `left ??` and keep `right`
                        if !collect_ctx_replacements(
                            &l.right,
                            c_name,
                            params,
                            out,
                            has_user_call,
                            allow_await,
                        ) {
                            return false;
                        }
                        let lsp = l.span();
                        let rsp = l.right.span();
                        out.push((lsp.start as usize, rsp.start as usize, String::new()));
                        return true;
                    }
                }
            }
            collect_ctx_replacements(&l.left, c_name, params, out, has_user_call, allow_await)
                && collect_ctx_replacements(
                    &l.right,
                    c_name,
                    params,
                    out,
                    has_user_call,
                    allow_await,
                )
        }
        Expression::ConditionalExpression(cond) => {
            collect_ctx_replacements(&cond.test, c_name, params, out, has_user_call, allow_await)
                && collect_ctx_replacements(
                    &cond.consequent,
                    c_name,
                    params,
                    out,
                    has_user_call,
                    allow_await,
                )
                && collect_ctx_replacements(
                    &cond.alternate,
                    c_name,
                    params,
                    out,
                    has_user_call,
                    allow_await,
                )
        }
        Expression::TemplateLiteral(tpl) => tpl.expressions.iter().all(|e| {
            collect_ctx_replacements(e, c_name, params, out, has_user_call, allow_await)
        }),
        Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
            ArrayExpressionElement::SpreadElement(sp) => collect_ctx_replacements(
                &sp.argument,
                c_name,
                params,
                out,
                has_user_call,
                allow_await,
            ),
            ArrayExpressionElement::Elision(_) => true,
            other => other.as_expression().is_some_and(|e| {
                collect_ctx_replacements(e, c_name, params, out, has_user_call, allow_await)
            }),
        }),
        Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| match prop {
            ObjectPropertyKind::ObjectProperty(p) => {
                if p.shorthand {
                    if let Expression::Identifier(id) = &p.value {
                        if id.name.as_str() == c_name {
                            return false;
                        }
                    }
                }
                collect_ctx_replacements(&p.value, c_name, params, out, has_user_call, allow_await)
            }
            ObjectPropertyKind::SpreadProperty(sp) => collect_ctx_replacements(
                &sp.argument,
                c_name,
                params,
                out,
                has_user_call,
                allow_await,
            ),
            ObjectPropertyKind::MethodProperty(_) => false,
        }),
        Expression::StaticMemberExpression(mem) => {
            // Check `c.req.path` / `c.req.method` / `c.req.url` / `c.req.raw`
            if let Expression::StaticMemberExpression(inner) = &mem.object {
                if let Expression::Identifier(obj) = &inner.object {
                    if obj.name.as_str() == c_name && inner.property.name.as_str() == "req" {
                        let replacement = match mem.property.name.as_str() {
                            "path" => Some("pathname"),
                            "method" => Some("method"),
                            "url" => Some("__url"),
                            // Optimization 35: Inline `c.req.raw` directly to `request`
                            "raw" => Some("request"),
                            _ => None,
                        };
                        if let Some(rep) = replacement {
                            let sp = mem.span();
                            out.push((sp.start as usize, sp.end as usize, rep.to_string()));
                            return true;
                        }
                        return false;
                    }
                }
            }
            if let Expression::Identifier(obj) = &mem.object {
                if obj.name.as_str() == c_name {
                    // Optimization 36: Inline `c.env` and `c.executionCtx` directly to Worker args
                    let replacement = match mem.property.name.as_str() {
                        "env" => Some("env"),
                        "executionCtx" => Some("executionCtx"),
                        _ => None,
                    };
                    if let Some(rep) = replacement {
                        let sp = mem.span();
                        out.push((sp.start as usize, sp.end as usize, rep.to_string()));
                        return true;
                    }
                    return false;
                }
            }
            collect_ctx_replacements(&mem.object, c_name, params, out, has_user_call, allow_await)
        }
        Expression::CallExpression(call) => {
            // Check `c.req.param(...)`, `c.param(...)`, `c.req.header("name")`, `c.req.query("key")`,
            // and Round 13 body methods `c.req.json()` / `text()` / `arrayBuffer()` / `blob()` / `formData()`
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                let prop_name = mem.property.name.as_str();
                if prop_name == "param" && call.arguments.len() <= 1 {
                    let is_c_param = match &mem.object {
                        Expression::Identifier(id) => id.name.as_str() == c_name,
                        Expression::StaticMemberExpression(inner) => {
                            inner.property.name.as_str() == "req"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                        }
                        _ => false,
                    };
                    if is_c_param {
                        if call.arguments.is_empty() {
                            // Optimization 17: Zero-context `c.req.param()` (all params object)
                            let mut seen = HashSet::<&str>::new();
                            let mut fields: Vec<String> = Vec::new();
                            for p in params.iter().rev() {
                                if seen.insert(p.name.as_str()) {
                                    let val = if p.safe_raw {
                                        p.expr.clone()
                                    } else {
                                        format!("__pyris_decode({})", p.expr)
                                    };
                                    fields.push(format!("{:?}: {val}", p.name));
                                }
                            }
                            fields.reverse();
                            let rep = format!("({{ {} }})", fields.join(", "));
                            let sp = call.span();
                            out.push((sp.start as usize, sp.end as usize, rep));
                            return true;
                        }
                        if let Some(Expression::StringLiteral(lit)) = call.arguments[0].as_expression()
                        {
                            if let Some(key) = lit.value.as_str() {
                                let rep = if let Some(p) =
                                    params.iter().rev().find(|p| p.name == key)
                                {
                                    if p.safe_raw {
                                        p.expr.clone()
                                    } else {
                                        format!("__pyris_decode({})", p.expr)
                                    }
                                } else {
                                    "undefined".to_string()
                                };
                                let sp = call.span();
                                out.push((sp.start as usize, sp.end as usize, rep));
                                return true;
                            }
                        }
                        return false;
                    }
                } else if matches!(
                    prop_name,
                    "json" | "text" | "arrayBuffer" | "blob" | "formData"
                ) && call.arguments.is_empty()
                {
                    let is_c_req = matches!(
                        &mem.object,
                        Expression::StaticMemberExpression(inner)
                            if inner.property.name.as_str() == "req"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    );
                    if is_c_req {
                        *has_user_call = true;
                        let sp = call.span();
                        out.push((
                            sp.start as usize,
                            sp.end as usize,
                            format!("request.{prop_name}()"),
                        ));
                        return true;
                    }
                } else if (prop_name == "header" || prop_name == "query") && call.arguments.len() == 1
                {
                    let is_c_req = matches!(
                        &mem.object,
                        Expression::StaticMemberExpression(inner)
                            if inner.property.name.as_str() == "req"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    );
                    if is_c_req {
                        if let Some(Expression::StringLiteral(lit)) = call.arguments[0].as_expression()
                        {
                            if let Some(key) = lit.value.as_str() {
                                if prop_name == "header" {
                                    let rep = format!("(request.headers.get({key:?}) ?? undefined)");
                                    let sp = call.span();
                                    out.push((sp.start as usize, sp.end as usize, rep));
                                    return true;
                                } else if !key.is_empty()
                                    && key
                                        .chars()
                                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
                                {
                                    let rep = format!("__pyris_query(__url, __queryStart, {key:?})");
                                    let sp = call.span();
                                    out.push((sp.start as usize, sp.end as usize, rep));
                                    return true;
                                }
                            }
                        }
                        return false;
                    }
                }
            }
            *has_user_call = true;
            collect_ctx_replacements(
                &call.callee,
                c_name,
                params,
                out,
                has_user_call,
                allow_await,
            ) && call.arguments.iter().all(|a| {
                a.as_expression().is_some_and(|e| {
                    collect_ctx_replacements(e, c_name, params, out, has_user_call, allow_await)
                })
            })
        }
        Expression::TaggedTemplateExpression(tt) => {
            *has_user_call = true;
            collect_ctx_replacements(&tt.tag, c_name, params, out, has_user_call, allow_await)
                && tt.quasi.expressions.iter().all(|e| {
                    collect_ctx_replacements(e, c_name, params, out, has_user_call, allow_await)
                })
        }
        Expression::ArrowFunctionExpression(arrow) if !arrow.r#async => {
            use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Statement};
            if arrow.params.rest.is_some() {
                return false;
            }
            for item in &arrow.params.items {
                let BindingPattern::BindingIdentifier(id) = &item.pattern else {
                    return false;
                };
                if id.name.as_str() == c_name {
                    return false;
                }
            }
            let body_expr = match &arrow.body {
                ArrowFunctionBody::FunctionBody(fb) => {
                    if fb.statements.len() != 1 {
                        return false;
                    }
                    let Statement::ReturnStatement(ret) = &fb.statements[0] else {
                        return false;
                    };
                    let Some(arg) = ret.argument.as_ref() else {
                        return false;
                    };
                    arg
                }
                other => {
                    let Some(e) = other.as_expression() else {
                        return false;
                    };
                    e
                }
            };
            collect_ctx_replacements(body_expr, c_name, params, out, has_user_call, false)
        }
        // Any other complex expression (closures, assignments, etc.) bails out safely
        _ => false,
    }
}

/// Compile-time JSON pre-serialization for constant JS object/array/primitive literals.
/// Eliminates runtime object allocation and `JSON.stringify()` calls on static JSON routes.
fn try_pre_serialize_json_expr(expr_src: &str) -> Option<String> {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, ObjectPropertyKind, PropertyKey, Statement};

    let wrapped = format!("({expr_src});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };

    fn eval_const_num(expr: &Expression<'_>) -> Option<f64> {
        use oxc_ast::ast::UnaryOperator;
        match expr {
            Expression::ParenthesizedExpression(p) => eval_const_num(&p.expression),
            Expression::NumericLiteral(n) if n.value.is_finite() => Some(n.value),
            Expression::UnaryExpression(u) => match u.operator {
                UnaryOperator::UnaryNegation => Some(-eval_const_num(&u.argument)?),
                UnaryOperator::UnaryPlus => eval_const_num(&u.argument),
                _ => None,
            },
            Expression::BinaryExpression(b) => eval_const_num_bin(b),
            _ => None,
        }
    }

    fn eval_const_num_bin(b: &oxc_ast::ast::BinaryExpression<'_>) -> Option<f64> {
        use oxc_ast::ast::BinaryOperator;
        let l = eval_const_num(&b.left)?;
        let r = eval_const_num(&b.right)?;
        let res = match b.operator {
            BinaryOperator::Addition => l + r,
            BinaryOperator::Subtraction => l - r,
            BinaryOperator::Multiplication => l * r,
            BinaryOperator::Division => {
                if r == 0.0 {
                    return None;
                }
                l / r
            }
            BinaryOperator::Remainder => {
                if r == 0.0 {
                    return None;
                }
                l % r
            }
            _ => return None,
        };
        res.is_finite().then_some(res)
    }

    fn eval_json(expr: &Expression<'_>, out: &mut String) -> Option<()> {
        match expr {
            Expression::ParenthesizedExpression(p) => eval_json(&p.expression, out),
            Expression::NullLiteral(_) => {
                out.push_str("null");
                Some(())
            }
            Expression::BooleanLiteral(b) => {
                out.push_str(if b.value { "true" } else { "false" });
                Some(())
            }
            Expression::NumericLiteral(n) => {
                if !n.value.is_finite() {
                    return None;
                }
                if n.value.fract() == 0.0 && n.value.abs() < 9007199254740991.0 {
                    out.push_str(&format!("{}", n.value as i64));
                } else {
                    out.push_str(&format!("{}", n.value));
                }
                Some(())
            }
            Expression::StringLiteral(s) => {
                let text = s.value.as_str()?;
                push_json_string(text, out);
                Some(())
            }
            // Optimization 50: Compile-time constant folding for static template literals, unary -/+/!, and arithmetic
            Expression::TemplateLiteral(tpl) if tpl.expressions.is_empty() && tpl.quasis.len() == 1 => {
                let text = tpl.quasis[0].value.cooked.as_ref()?.as_str()?;
                push_json_string(text, out);
                Some(())
            }
            Expression::UnaryExpression(u) => {
                use oxc_ast::ast::UnaryOperator;
                match u.operator {
                    UnaryOperator::UnaryNegation => {
                        let v = eval_const_num(&u.argument)?;
                        let neg = -v;
                        if !neg.is_finite() {
                            return None;
                        }
                        if neg.fract() == 0.0 && neg.abs() < 9007199254740991.0 {
                            out.push_str(&format!("{}", neg as i64));
                        } else {
                            out.push_str(&format!("{neg}"));
                        }
                        Some(())
                    }
                    UnaryOperator::LogicalNot => {
                        if let Expression::BooleanLiteral(b) = &u.argument {
                            out.push_str(if !b.value { "true" } else { "false" });
                            Some(())
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            Expression::BinaryExpression(b) => {
                let v = eval_const_num_bin(b)?;
                if !v.is_finite() {
                    return None;
                }
                if v.fract() == 0.0 && v.abs() < 9007199254740991.0 {
                    out.push_str(&format!("{}", v as i64));
                } else {
                    out.push_str(&format!("{v}"));
                }
                Some(())
            }
            Expression::ArrayExpression(arr) => {
                out.push('[');
                for (i, elem) in arr.elements.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let expr = match elem {
                        ArrayExpressionElement::SpreadElement(_)
                        | ArrayExpressionElement::Elision(_) => return None,
                        _ => elem.as_expression()?,
                    };
                    eval_json(expr, out)?;
                }
                out.push(']');
                Some(())
            }
            Expression::ObjectExpression(obj) => {
                out.push('{');
                for (i, prop) in obj.properties.iter().enumerate() {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    if p.shorthand {
                        return None;
                    }
                    if i > 0 {
                        out.push(',');
                    }
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    push_json_string(key, out);
                    out.push(':');
                    eval_json(&p.value, out)?;
                }
                out.push('}');
                Some(())
            }
            _ => None,
        }
    }

    fn push_json_string(s: &str, out: &mut String) {
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }

    let mut json = String::new();
    eval_json(&stmt.expression, &mut json)?;
    Some(json)
}

/// Compile a dynamic object/array literal into a fast string-concatenation JSON
/// template (bypassing `JSON.stringify` reflection and intermediate object allocation)
/// whenever every dynamic value is guaranteed non-undefined.
/// Fuses `__pyris_jstr(__pyris_decode(x))` into single-pass `__pyris_jstr_dec(x)` and
/// skips escaping/decoding completely for `safe_raw_vars` (e.g., `[0-9]+`).
fn try_compile_fast_json_template(js_expr: &str, safe_raw_vars: &HashSet<&str>) -> Option<String> {
    use oxc_ast::ast::{
        ArrayExpressionElement, Expression, LogicalOperator, ObjectPropertyKind, PropertyKey,
        Statement,
    };

    let wrapped = format!("({js_expr});");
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
    if !matches!(
        expr,
        Expression::ObjectExpression(_) | Expression::ArrayExpression(_)
    ) {
        return None;
    }

    fn is_guaranteed_string(e: &Expression<'_>, safe_raw_vars: &HashSet<&str>) -> bool {
        match e {
            Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => true,
            Expression::Identifier(id) => {
                matches!(id.name.as_str(), "pathname" | "method" | "__url")
                    || safe_raw_vars.contains(id.name.as_str())
            }
            Expression::CallExpression(call) => {
                // Optimization 37: `String(x)` and `.toLowerCase()/.toUpperCase()/.trim()` on guaranteed strings
                match &call.callee {
                    Expression::Identifier(id) => {
                        matches!(id.name.as_str(), "__pyris_decode" | "String")
                    }
                    Expression::StaticMemberExpression(mem) if call.arguments.is_empty() => {
                        matches!(
                            mem.property.name.as_str(),
                            "toLowerCase" | "toUpperCase" | "trim" | "trimStart" | "trimEnd"
                        ) && is_guaranteed_string(&mem.object, safe_raw_vars)
                    }
                    _ => false,
                }
            }
            Expression::LogicalExpression(l) if l.operator == LogicalOperator::Coalesce => {
                is_guaranteed_string(&l.right, safe_raw_vars)
            }
            Expression::ParenthesizedExpression(p) => {
                is_guaranteed_string(&p.expression, safe_raw_vars)
            }
            // Optimization 46: Ternary `cond ? strA : strB` in Fast-JSON template
            Expression::ConditionalExpression(cond) => {
                is_guaranteed_string(&cond.consequent, safe_raw_vars)
                    && is_guaranteed_string(&cond.alternate, safe_raw_vars)
            }
            _ => false,
        }
    }

    fn is_string_or_nullish(e: &Expression<'_>, safe_raw_vars: &HashSet<&str>) -> bool {
        if is_guaranteed_string(e, safe_raw_vars) {
            return true;
        }
        match e {
            Expression::Identifier(id) => id.name.as_str() == "undefined",
            Expression::NullLiteral(_) => true,
            Expression::CallExpression(call) => {
                matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "__pyris_query")
            }
            Expression::ParenthesizedExpression(p) => {
                is_string_or_nullish(&p.expression, safe_raw_vars)
            }
            Expression::LogicalExpression(l) if l.operator == LogicalOperator::Coalesce => {
                matches!(l.right, Expression::NullLiteral(_))
                    || is_string_or_nullish(&l.right, safe_raw_vars)
            }
            _ => false,
        }
    }

    fn extract_decode_arg<'a>(e: &'a Expression<'a>) -> Option<&'a Expression<'a>> {
        match e {
            Expression::ParenthesizedExpression(p) => extract_decode_arg(&p.expression),
            Expression::CallExpression(call) if call.arguments.len() == 1 => {
                if matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "__pyris_decode")
                {
                    call.arguments[0].as_expression()
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn is_guaranteed_primitive_json(e: &Expression<'_>) -> bool {
        use oxc_ast::ast::{BinaryOperator, UnaryOperator};
        match e {
            Expression::ParenthesizedExpression(p) => is_guaranteed_primitive_json(&p.expression),
            Expression::UnaryExpression(u) => u.operator == UnaryOperator::LogicalNot,
            Expression::BinaryExpression(b) => matches!(
                b.operator,
                BinaryOperator::StrictEquality
                    | BinaryOperator::StrictInequality
                    | BinaryOperator::Equality
                    | BinaryOperator::Inequality
                    | BinaryOperator::LessThan
                    | BinaryOperator::LessEqualThan
                    | BinaryOperator::GreaterThan
                    | BinaryOperator::GreaterEqualThan
            ),
            Expression::StaticMemberExpression(mem) => mem.property.name.as_str() == "length",
            Expression::CallExpression(call) => {
                matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "Boolean")
            }
            Expression::ConditionalExpression(cond) => {
                (is_guaranteed_primitive_json(&cond.consequent)
                    || matches!(cond.consequent, Expression::BooleanLiteral(_) | Expression::NumericLiteral(_) | Expression::NullLiteral(_)))
                    && (is_guaranteed_primitive_json(&cond.alternate)
                        || matches!(cond.alternate, Expression::BooleanLiteral(_) | Expression::NumericLiteral(_) | Expression::NullLiteral(_)))
            }
            _ => false,
        }
    }

    enum Chunk {
        Lit(String),
        Dyn(String),
    }

    fn emit_val(
        val: &Expression<'_>,
        wrapped: &str,
        safe_raw_vars: &HashSet<&str>,
        cur_lit: &mut String,
        chunks: &mut Vec<Chunk>,
        has_dyn: &mut bool,
    ) -> Option<()> {
        let val = match val {
            Expression::ParenthesizedExpression(p) => &p.expression,
            other => other,
        };
        let vspan = val.span();
        let vsrc = &wrapped[vspan.start as usize..vspan.end as usize];

        if let Some(const_json) = try_pre_serialize_json_expr(vsrc) {
            cur_lit.push_str(&const_json);
            return Some(());
        }

        match val {
            Expression::ObjectExpression(obj) => {
                cur_lit.push('{');
                for (i, prop) in obj.properties.iter().enumerate() {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    if i > 0 {
                        cur_lit.push(',');
                    }
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    cur_lit.push_str(&format!("{key:?}:"));
                    emit_val(&p.value, wrapped, safe_raw_vars, cur_lit, chunks, has_dyn)?;
                }
                cur_lit.push('}');
                Some(())
            }
            Expression::ArrayExpression(arr) => {
                cur_lit.push('[');
                for (i, elem) in arr.elements.iter().enumerate() {
                    if i > 0 {
                        cur_lit.push(',');
                    }
                    let e = match elem {
                        ArrayExpressionElement::SpreadElement(_)
                        | ArrayExpressionElement::Elision(_) => return None,
                        _ => elem.as_expression()?,
                    };
                    emit_val(e, wrapped, safe_raw_vars, cur_lit, chunks, has_dyn)?;
                }
                cur_lit.push(']');
                Some(())
            }
            Expression::Identifier(id) if safe_raw_vars.contains(id.name.as_str()) => {
                // Safe raw ASCII param (e.g. `[0-9]+`) needs neither decoding nor JSON escaping
                cur_lit.push('"');
                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                chunks.push(Chunk::Dyn(id.name.as_str().to_string()));
                cur_lit.push('"');
                *has_dyn = true;
                Some(())
            }
            _ if is_guaranteed_string(val, safe_raw_vars) => {
                if let Some(inner_arg) = extract_decode_arg(val) {
                    let aspan = inner_arg.span();
                    let asrc = &wrapped[aspan.start as usize..aspan.end as usize];
                    cur_lit.push('"');
                    chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                    chunks.push(Chunk::Dyn(format!("__pyris_jstr_dec({asrc})")));
                    cur_lit.push('"');
                } else {
                    chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                    chunks.push(Chunk::Dyn(format!("__pyris_jstr({vsrc})")));
                }
                *has_dyn = true;
                Some(())
            }
            _ if is_guaranteed_primitive_json(val) => {
                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                chunks.push(Chunk::Dyn(format!("({vsrc})")));
                *has_dyn = true;
                Some(())
            }
            Expression::LogicalExpression(l)
                if l.operator == LogicalOperator::Coalesce
                    && matches!(l.right, Expression::NullLiteral(_))
                    && is_string_or_nullish(&l.left, safe_raw_vars) =>
            {
                let lspan = l.left.span();
                let lsrc = &wrapped[lspan.start as usize..lspan.end as usize];
                chunks.push(Chunk::Lit(std::mem::take(cur_lit)));
                chunks.push(Chunk::Dyn(format!(
                    "(({lsrc}) == null ? \"null\" : __pyris_jstr({lsrc}))"
                )));
                *has_dyn = true;
                Some(())
            }
            _ => None,
        }
    }

    let mut chunks: Vec<Chunk> = Vec::new();
    let mut cur_lit = String::new();
    let mut has_dyn = false;
    emit_val(
        expr,
        &wrapped,
        safe_raw_vars,
        &mut cur_lit,
        &mut chunks,
        &mut has_dyn,
    )?;
    if !cur_lit.is_empty() {
        chunks.push(Chunk::Lit(cur_lit));
    }

    if !has_dyn {
        return None;
    }

    let parts: Vec<String> = chunks
        .into_iter()
        .filter_map(|c| match c {
            Chunk::Lit(s) if s.is_empty() => None,
            Chunk::Lit(s) => Some(format!("{s:?}")),
            Chunk::Dyn(d) => Some(d),
        })
        .collect();
    Some(parts.join(" + "))
}

fn emit_chain_return_with_ctx(
    out: &mut String,
    indent: &str,
    chain: &[String],
    head_aware: bool,
    needs_head_helper: bool,
    chain_pool: &mut ChainPool,
) {
    let head_arg = if head_aware { "__isHead" } else { "false" };
    let head_suffix = if needs_head_helper {
        format!(", {head_arg}")
    } else {
        String::new()
    };
    if chain.len() == 1 {
        let h = &chain[0];
        out.push_str(&format!(
            "{indent}return __pyris_single({h}(c, __pyris_noop_next), c{head_suffix});\n"
        ));
    } else if chain.len() == 2 {
        out.push_str(&format!(
            "{indent}return __pyris_compose2({}, {}, c{head_suffix});\n",
            chain[0], chain[1]
        ));
    } else {
        let idx = chain_pool.intern(chain);
        out.push_str(&format!(
            "{indent}return __pyris_compose_head(__CH_{idx}, c{head_suffix});\n"
        ));
    }
}

fn emit_chain_return(
    out: &mut String,
    indent: &str,
    chain: &[String],
    head_aware: bool,
    needs_head_helper: bool,
    route_path: Option<&str>,
    chain_pool: &mut ChainPool,
) {
    let head_arg = if head_aware { "__isHead" } else { "false" };
    let head_suffix = if needs_head_helper {
        format!(", {head_arg}")
    } else {
        String::new()
    };
    let rp_stmt = match route_path {
        Some(rp) => format!(" c._routePath = {rp:?};"),
        None => String::new(),
    };
    if chain.len() == 1 {
        let h = &chain[0];
        out.push_str(&format!(
            "{indent}{{ const c = new __PyrisContext(request, pathname, env, executionCtx);{rp_stmt} return __pyris_single({h}(c, __pyris_noop_next), c{head_suffix}); }}\n"
        ));
    } else if chain.len() == 2 {
        out.push_str(&format!(
            "{indent}{{ const c = new __PyrisContext(request, pathname, env, executionCtx);{rp_stmt} return __pyris_compose2({}, {}, c{head_suffix}); }}\n",
            chain[0], chain[1]
        ));
    } else {
        let idx = chain_pool.intern(chain);
        out.push_str(&format!(
            "{indent}{{ const c = new __PyrisContext(request, pathname, env, executionCtx);{rp_stmt} return __pyris_compose_head(__CH_{idx}, c{head_suffix}); }}\n"
        ));
    }
}

fn build_inlined_return_stmt(
    res: &InlineResponse,
    mws: &[StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
) -> Option<String> {
    let status = res.status;
    let body_expr = &res.body_expr;

    if mws.is_empty() && res.extra_headers.is_empty() {
        let (get_expr, head_expr) = match &res.kind {
            InlineKind::Text | InlineKind::Body => {
                if status == 200 {
                    (
                        format!("new Response({body_expr})"),
                        "new Response(null)".to_string(),
                    )
                } else {
                    let idx = header_pool.intern(status, BTreeMap::new());
                    (
                        format!("new Response({body_expr}, __HDR_{idx})"),
                        format!("new Response(null, __HDR_{idx})"),
                    )
                }
            }
            InlineKind::Json => {
                if status == 200 {
                    (
                        format!("new Response({body_expr}, __JSON_200)"),
                        "new Response(null, __JSON_200)".to_string(),
                    )
                } else {
                    let mut h = BTreeMap::new();
                    h.insert(
                        "content-type".to_string(),
                        "application/json; charset=UTF-8".to_string(),
                    );
                    let idx = header_pool.intern(status, h);
                    (
                        format!("new Response({body_expr}, __HDR_{idx})"),
                        format!("new Response(null, __HDR_{idx})"),
                    )
                }
            }
            InlineKind::Html => {
                if status == 200 {
                    (
                        format!("new Response({body_expr}, __HTML_200)"),
                        "new Response(null, __HTML_200)".to_string(),
                    )
                } else {
                    let mut h = BTreeMap::new();
                    h.insert(
                        "content-type".to_string(),
                        "text/html; charset=UTF-8".to_string(),
                    );
                    let idx = header_pool.intern(status, h);
                    (
                        format!("new Response({body_expr}, __HDR_{idx})"),
                        format!("new Response(null, __HDR_{idx})"),
                    )
                }
            }
            InlineKind::RedirectStatic(loc) => {
                let mut h = BTreeMap::new();
                h.insert("location".to_string(), loc.clone());
                let idx = header_pool.intern(status, h);
                let expr = format!("new Response(null, __HDR_{idx})");
                (expr.clone(), expr)
            }
            InlineKind::RedirectDynamic => {
                let expr = format!(
                    "new Response(null, {{ status: {status}, headers: {{ location: {body_expr} }} }})"
                );
                (expr.clone(), expr)
            }
        };
        return Some(if head_aware && get_expr != head_expr {
            format!("return __isHead ? {head_expr} : {get_expr};")
        } else {
            format!("return {get_expr};")
        });
    }

    if matches!(res.kind, InlineKind::RedirectDynamic) {
        return None;
    }
    let mut headers = BTreeMap::new();
    for mw in mws {
        for (k, v) in &mw.pre {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    match &res.kind {
        InlineKind::Json => {
            headers
                .entry("content-type".to_string())
                .or_insert_with(|| "application/json; charset=UTF-8".to_string());
        }
        InlineKind::Html => {
            headers
                .entry("content-type".to_string())
                .or_insert_with(|| "text/html; charset=UTF-8".to_string());
        }
        InlineKind::Text => {
            headers
                .entry("content-type".to_string())
                .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
        }
        InlineKind::RedirectStatic(loc) => {
            headers.insert("location".to_string(), loc.clone());
        }
        InlineKind::Body | InlineKind::RedirectDynamic => {}
    }
    for (k, v) in &res.extra_headers {
        headers.insert(k.to_ascii_lowercase(), v.clone());
    }
    for mw in mws.iter().rev() {
        for (k, v) in &mw.post {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &mw.post_delete {
            headers.remove(&k.to_ascii_lowercase());
        }
    }
    let idx = header_pool.intern(status, headers);
    let is_null_body = matches!(res.kind, InlineKind::RedirectStatic(_)) || body_expr == "null";
    Some(if head_aware && !is_null_body {
        format!("return __isHead ? new Response(null, __HDR_{idx}) : new Response({body_expr}, __HDR_{idx});")
    } else {
        format!("return new Response({body_expr}, __HDR_{idx});")
    })
}

#[allow(clippy::too_many_arguments)]
fn try_inline_chain(
    chain: &[String],
    params: &[TrieParam],
    allow_non_options_mw: bool,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
) -> Option<(InlineResponse, Vec<StaticHeaderMw>)> {
    let last_code = chain.last().and_then(|id| handler_code_map.get(id))?;
    let mut static_mws = Vec::with_capacity(chain.len().saturating_sub(1));
    let mut active_renderer: Option<JsxRendererMw> = None;

    for mw_id in &chain[..chain.len().saturating_sub(1)] {
        let mw_code = handler_code_map.get(mw_id)?;
        if let Some(parsed_mw) = extract_static_header_middleware(mw_code, official_mw) {
            if parsed_mw.non_options_only && !allow_non_options_mw {
                return None;
            }
            static_mws.push(parsed_mw);
        } else if let Some(r) = jsx_aot::extract_jsx_renderer_middleware(mw_code, jsx_ctx) {
            if active_renderer.is_some() {
                return None;
            }
            active_renderer = Some(r);
        } else {
            return None;
        }
    }

    let inlined =
        try_inline_dynamic_parts_with_jsx(last_code, params, jsx_ctx, active_renderer.as_ref())?;
    if !static_mws.is_empty() && matches!(inlined.kind, InlineKind::RedirectDynamic) {
        return None;
    }
    Some((inlined, static_mws))
}

#[allow(clippy::too_many_arguments)]
fn emit_inlined_response_with_mws(
    out: &mut String,
    indent: &str,
    inlined: &InlineResponse,
    mws: &[StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    async_catch: &str,
) -> bool {
    let mut auth_guards = Vec::new();
    for (mw_idx, mw) in mws.iter().enumerate() {
        for tok in &mw.bearer_tokens {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
            h.insert("www-authenticate".to_string(), "Bearer realm=\"\"".to_string());
            for outer in mws[..mw_idx].iter().rev() {
                for (k, v) in &outer.post {
                    h.insert(k.to_ascii_lowercase(), v.clone());
                }
                for k in &outer.post_delete {
                    h.remove(&k.to_ascii_lowercase());
                }
            }
            let idx = header_pool.intern(401, h);
            let expected = format!("Bearer {tok}");
            auth_guards.push(format!(
                "if (request.headers.get(\"authorization\") !== {expected:?}) return new Response(\"Unauthorized\", __HDR_{idx});"
            ));
        }
        for ba in &mw.basic_auths {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
            let escaped_realm = ba.realm.replace('\\', "\\\\").replace('"', "\\\"");
            h.insert(
                "www-authenticate".to_string(),
                format!("Basic realm=\"{escaped_realm}\""),
            );
            for outer in mws[..mw_idx].iter().rev() {
                for (k, v) in &outer.post {
                    h.insert(k.to_ascii_lowercase(), v.clone());
                }
                for k in &outer.post_delete {
                    h.remove(&k.to_ascii_lowercase());
                }
            }
            let idx = header_pool.intern(401, h);
            let expected_full = format!("Basic {}", ba.expected_b64);
            let expected_b64 = &ba.expected_b64;
            let msg = &ba.invalid_message;
            auth_guards.push(format!(
                "{{ const __ba = request.headers.get(\"authorization\"); if (__ba !== {expected_full:?} && (!__ba || !/^ *basic +[^ ]+ *$/i.test(__ba) || __ba.trim().slice(5).trim() !== {expected_b64:?})) return new Response({msg:?}, __HDR_{idx}); }}"
            ));
        }
    }

    let mut early_stmts = Vec::with_capacity(inlined.early_returns.len());
    for er in &inlined.early_returns {
        let Some(er_ret) = build_inlined_return_stmt(&er.res, mws, head_aware, header_pool) else {
            return false;
        };
        early_stmts.push(format!("if ({}) {er_ret}", er.cond));
    }

    let Some(ret_stmt) = build_inlined_return_stmt(inlined, mws, head_aware, header_pool) else {
        return false;
    };

    if inlined.is_async {
        let mut inner = Vec::new();
        inner.extend(inlined.preamble.iter().cloned());
        inner.extend(early_stmts);
        inner.push(ret_stmt);
        let async_ret = format!(
            "return (async () => {{ try {{ {} }} catch (err) {{ {async_catch} }} }})();",
            inner.join(" ")
        );
        if auth_guards.is_empty() {
            out.push_str(&format!("{indent}{async_ret}\n"));
        } else {
            let mut parts = auth_guards;
            parts.push(async_ret);
            out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
        }
    } else if auth_guards.is_empty() && inlined.preamble.is_empty() && early_stmts.is_empty() {
        out.push_str(&format!("{indent}{ret_stmt}\n"));
    } else {
        let mut parts = Vec::new();
        parts.extend(auth_guards);
        parts.extend(inlined.preamble.iter().cloned());
        parts.extend(early_stmts);
        parts.push(ret_stmt);
        out.push_str(&format!("{indent}{{ {} }}\n", parts.join(" ")));
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn emit_static_chain_return(
    out: &mut String,
    chain: &[String],
    head_aware: bool,
    allow_non_options_mw: bool,
    needs_head_helper: bool,
    handler_code_map: &HashMap<String, String>,
    route_path: Option<&str>,
    header_pool: &mut FusedHeaderPool,
    chain_pool: &mut ChainPool,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
    async_catch: &str,
) {
    if let Some((inlined, mws)) = try_inline_chain(
        chain,
        &[],
        allow_non_options_mw,
        handler_code_map,
        official_mw,
        jsx_ctx,
    ) {
        if emit_inlined_response_with_mws(
            out,
            "",
            &inlined,
            &mws,
            head_aware,
            header_pool,
            async_catch,
        ) {
            return;
        }
    }
    emit_chain_return(
        out,
        "",
        chain,
        head_aware,
        needs_head_helper,
        route_path,
        chain_pool,
    );
}

fn fuse_static_mws_headers(
    mws: &[StaticHeaderMw],
    default_ct: Option<&str>,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for mw in mws {
        for (k, v) in &mw.pre {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    if let Some(ct) = default_ct {
        headers
            .entry("content-type".to_string())
            .or_insert_with(|| ct.to_string());
    }
    for mw in mws.iter().rev() {
        for (k, v) in &mw.post {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &mw.post_delete {
            headers.remove(&k.to_ascii_lowercase());
        }
    }
    headers
}

#[allow(clippy::too_many_arguments)]
fn emit_fetch_function(
    out: &mut String,
    app: &AppIR,
    regex_map: &HashMap<String, usize>,
    handler_code_map: &HashMap<String, String>,
    features: &RuntimeFeatures,
    jsx_ctx: &JsxContext,
    header_pool: &mut FusedHeaderPool,
    chain_pool: &mut ChainPool,
) {
    let official_mw = collect_official_mw_bindings(app);
    let async_catch = if let Some(oe_inlined) = can_inline_on_error(app, jsx_ctx) {
        let mut s = String::new();
        emit_inlined_response_with_mws(&mut s, "", &oe_inlined, &[], false, header_pool, "");
        s.trim().to_string()
    } else if features.needs_context {
        "return __pyris_on_error(err, new __PyrisContext(request, pathname, env, executionCtx));"
            .to_string()
    } else {
        "return (err && typeof err.getResponse === \"function\") ? err.getResponse() : new Response(\"Internal Server Error\", { status: 500 });"
            .to_string()
    };
    out.push_str("function __pyris_fetch(request, env, executionCtx) {\n");
    out.push_str("  const __url = request.url;\n");
    out.push_str("  const __pathStart = __url.charCodeAt(4) === 58 || __url.charCodeAt(5) === 58 ? __url.indexOf(\"/\", 8) : __url.indexOf(\"/\", __url.indexOf(\"://\") + 3);\n");
    let path_decl = if app.strict { "const" } else { "let" };
    if features.needs_query_helper {
        out.push_str("  const __queryStart = __pathStart === -1 ? -1 : __url.indexOf(\"?\", __pathStart);\n");
        out.push_str(&format!(
            "  {path_decl} pathname = __pathStart === -1 ? \"/\" : (__queryStart === -1 ? __url.slice(__pathStart) : __url.slice(__pathStart, __queryStart));\n"
        ));
    } else {
        // Optimization 18: Single `__pathStart === -1` check when query helper is not needed
        out.push_str("  let __q;\n");
        out.push_str(&format!(
            "  {path_decl} pathname = __pathStart === -1 ? \"/\" : ((__q = __url.indexOf(\"?\", __pathStart)) === -1 ? __url.slice(__pathStart) : __url.slice(__pathStart, __q));\n"
        ));
    }

    if !app.strict {
        out.push_str(
            "  if (pathname.length > 1 && pathname.charCodeAt(pathname.length - 1) === 47) pathname = pathname.slice(0, -1);\n",
        );
    }

    out.push_str("  const method = request.method;\n");
    // Optimization 14: Omit outer try/catch on pure zero-context fast path
    if features.needs_fetch_try {
        out.push_str("  try {\n");
    }

    let mut static_by_method: BTreeMap<String, BTreeMap<String, Vec<&RouteEntry>>> =
        BTreeMap::new();
    let mut dynamic_by_method: BTreeMap<String, Vec<&RouteEntry>> = BTreeMap::new();
    let mut all_static: BTreeMap<String, Vec<&RouteEntry>> = BTreeMap::new();
    let mut all_dynamic: Vec<&RouteEntry> = Vec::new();

    for route in &app.routes {
        let key = if !app.strict && route.path.raw.len() > 1 && route.path.raw.ends_with('/') {
            route.path.raw.trim_end_matches('/').to_string()
        } else {
            route.path.raw.clone()
        };

        if route.method == HttpMethod::All {
            if route.path.is_static() {
                all_static.entry(key).or_default().push(route);
            } else {
                all_dynamic.push(route);
            }
        } else {
            let m = route.method.as_str().to_string();
            if route.path.is_static() {
                static_by_method
                    .entry(m)
                    .or_default()
                    .entry(key)
                    .or_default()
                    .push(route);
            } else {
                dynamic_by_method.entry(m).or_default().push(route);
            }
        }
    }

    let mut methods: Vec<String> = static_by_method
        .keys()
        .chain(dynamic_by_method.keys())
        .cloned()
        .collect();
    methods.sort();
    methods.dedup();
    // Place GET first for hottest branch ordering
    if let Some(pos) = methods.iter().position(|m| m == "GET") {
        let get = methods.remove(pos);
        methods.insert(0, get);
    }

    let has_get = methods.iter().any(|m| m == "GET");
    let has_head = methods.iter().any(|m| m == "HEAD");
    let method_var = if has_get && !has_head {
        out.push_str("    const __isHead = method === \"HEAD\";\n");
        out.push_str("    const __m = __isHead ? \"GET\" : method;\n");
        "__m"
    } else {
        // Optimization 40: Omit redundant `const __m = method;` when no HEAD-to-GET rewrite is needed
        "method"
    };

    let emit_trie_for_root = |out: &mut String,
                              root: &TrieNode,
                              body_ind: &str,
                              allow_non_options_mw: bool,
                              header_pool: &mut FusedHeaderPool,
                              chain_pool: &mut ChainPool| {
        emit_trie(out, root, body_ind, &mut |buf, ind, route, params| {
            if let Some((inlined, mws)) = try_inline_chain(
                &route.chain,
                params,
                allow_non_options_mw,
                handler_code_map,
                &official_mw,
                jsx_ctx,
            ) {
                if emit_inlined_response_with_mws(
                    buf,
                    ind,
                    &inlined,
                    &mws,
                    route.head_aware,
                    header_pool,
                    &async_catch,
                ) {
                    return;
                }
            }
            buf.push_str(&format!(
                "{ind}const c = new __PyrisContext(request, pathname, env, executionCtx);\n"
            ));
            if let Some(rp) = &route.route_path {
                buf.push_str(&format!("{ind}c._routePath = {rp:?};\n"));
            }
            emit_params(buf, ind, params);
            emit_chain_return_with_ctx(
                buf,
                ind,
                &route.chain,
                route.head_aware,
                features.needs_head_helper,
                chain_pool,
            );
        });
    };

    // Unified single-switch method dispatch (merges static O(1) switch + compiled Segment Trie)
    let has_any_routes = !methods.is_empty() || !all_static.is_empty() || !all_dynamic.is_empty();
    if has_any_routes {
        let single_method_if =
            methods.len() == 1 && all_static.is_empty() && all_dynamic.is_empty();
        if !single_method_if {
            out.push_str(&format!("    switch ({method_var}) {{\n"));
        }
        for m in &methods {
            let mut merged_static: BTreeMap<String, Vec<&RouteEntry>> = BTreeMap::new();
            if let Some(map) = static_by_method.get(m) {
                for (path, entries) in map {
                    merged_static
                        .entry(path.clone())
                        .or_default()
                        .extend(entries.iter().copied());
                }
            }
            for (path, entries) in &all_static {
                merged_static
                    .entry(path.clone())
                    .or_default()
                    .extend(entries.iter().copied());
            }

            let mut merged_dyn: Vec<&RouteEntry> = Vec::new();
            if let Some(list) = dynamic_by_method.get(m) {
                merged_dyn.extend(list.iter().copied());
            }
            merged_dyn.extend(all_dynamic.iter().copied());
            merged_dyn.sort_by_key(|r| r.order);

            if merged_static.is_empty() && merged_dyn.is_empty() {
                continue;
            }

            let head_aware = has_get && !has_head && m == "GET";
            let allow_non_options_mw = m != "OPTIONS";
            let body_ind = if single_method_if {
                out.push_str(&format!("    if ({method_var} === {m:?}) {{\n"));
                "      "
            } else {
                out.push_str(&format!("      case {m:?}: {{\n"));
                "        "
            };

            if !merged_static.is_empty() {
                // Optimization 28: Use direct `if (pathname === ...)` when a method has only 1-2 static routes
                if merged_static.len() <= 2 {
                    for (path, entries) in &merged_static {
                        let chain = build_route_chain(app, entries);
                        let rp = features.req_route_meta.then_some(path.as_str());
                        out.push_str(&format!("{body_ind}if (pathname === {path:?}) "));
                        emit_static_chain_return(
                            out,
                            &chain,
                            head_aware,
                            allow_non_options_mw,
                            features.needs_head_helper,
                            handler_code_map,
                            rp,
                            header_pool,
                            chain_pool,
                            &official_mw,
                            jsx_ctx,
                            &async_catch,
                        );
                    }
                } else {
                    out.push_str(&format!("{body_ind}switch (pathname) {{\n"));
                    for (path, entries) in &merged_static {
                        let chain = build_route_chain(app, entries);
                        let rp = features.req_route_meta.then_some(path.as_str());
                        out.push_str(&format!("{body_ind}  case {path:?}: "));
                        emit_static_chain_return(
                            out,
                            &chain,
                            head_aware,
                            allow_non_options_mw,
                            features.needs_head_helper,
                            handler_code_map,
                            rp,
                            header_pool,
                            chain_pool,
                            &official_mw,
                            jsx_ctx,
                            &async_catch,
                        );
                    }
                    out.push_str(&format!("{body_ind}}}\n"));
                }
            }

            if !merged_dyn.is_empty() {
                let mut root = TrieNode::default();
                for route in &merged_dyn {
                    let chain = build_route_chain(app, &[route]);
                    root.insert(
                        &route.path.segments,
                        TrieRoute {
                            order: route.order,
                            chain,
                            head_aware,
                            route_path: features.req_route_meta.then(|| route.path.raw.clone()),
                        },
                        regex_map,
                    );
                }
                out.push_str(&format!("{body_ind}const __plen = pathname.length;\n"));
                emit_trie_for_root(
                    out,
                    &root,
                    body_ind,
                    allow_non_options_mw,
                    header_pool,
                    chain_pool,
                );
            }

            if single_method_if {
                out.push_str("    }\n");
            } else {
                out.push_str("        break;\n");
                out.push_str("      }\n");
            }
        }

        if !all_static.is_empty() || !all_dynamic.is_empty() {
            out.push_str("      default: {\n");
            if !all_static.is_empty() {
                out.push_str("        switch (pathname) {\n");
                for (path, entries) in &all_static {
                    let chain = build_route_chain(app, entries);
                    let rp = features.req_route_meta.then_some(path.as_str());
                    out.push_str(&format!("          case {path:?}: "));
                    emit_static_chain_return(
                        out,
                        &chain,
                        false,
                        false,
                        features.needs_head_helper,
                        handler_code_map,
                        rp,
                        header_pool,
                        chain_pool,
                        &official_mw,
                        jsx_ctx,
                        &async_catch,
                    );
                }
                out.push_str("        }\n");
            }
            if !all_dynamic.is_empty() {
                let mut all_root = TrieNode::default();
                let mut sorted_all = all_dynamic.clone();
                sorted_all.sort_by_key(|r| r.order);
                for route in &sorted_all {
                    let chain = build_route_chain(app, &[route]);
                    all_root.insert(
                        &route.path.segments,
                        TrieRoute {
                            order: route.order,
                            chain,
                            head_aware: false,
                            route_path: features.req_route_meta.then(|| route.path.raw.clone()),
                        },
                        regex_map,
                    );
                }
                out.push_str("        const __plen = pathname.length;\n");
                emit_trie_for_root(out, &all_root, "        ", false, header_pool, chain_pool);
            }
            out.push_str("        break;\n");
            out.push_str("      }\n");
        }

        if !single_method_if {
            out.push_str("    }\n");
        }
    }

    // 3. Hybrid dynamic fallback + 404 fallback (still executes scoped & global middlewares)
    let mut global_mws: Vec<(usize, String)> = Vec::new();
    for mw in &app.middlewares {
        if mw.path.raw == "*" || mw.path.raw == "/*" {
            for h in &mw.handlers {
                global_mws.push((mw.order, h.id.clone()));
            }
        }
    }
    global_mws.sort_by_key(|(o, _)| *o);
    let global_mw_ids: Vec<String> = global_mws.into_iter().map(|(_, id)| id).collect();

    if !app.dynamic_stmts.is_empty() {
        let head_arg = if has_get && !has_head { "__isHead" } else { "false" };
        out.push_str("    const __dynC = new __PyrisContext(request, pathname, env, executionCtx);\n");
        out.push_str(&format!(
            "    const __dynRes = __pyris_dyn.dispatch({method_var}, pathname, __dynC, {head_arg}, [{}]);\n",
            global_mw_ids.join(", ")
        ));
        out.push_str("    if (__dynRes !== null) return __dynRes;\n");
    }

    let fuse_404_mw = can_fuse_404_middlewares(app, handler_code_map, &official_mw, jsx_ctx);
    let nf_head_suffix = if features.needs_head_helper { ", false" } else { "" };
    if global_mw_ids.is_empty() && app.middlewares.is_empty() {
        if app.not_found.is_none() {
            out.push_str("    return new Response(\"404 Not Found\", __NOT_FOUND_404);\n");
        } else if let Some(nf_inlined) = can_inline_not_found(app, jsx_ctx) {
            // Optimization 30: Zero-context custom notFound handler inlining
            emit_inlined_response_with_mws(out, "    ", &nf_inlined, &[], false, header_pool, "");
        } else {
            out.push_str("    return __pyris_not_found(new __PyrisContext(request, pathname, env, executionCtx));\n");
        }
    } else if fuse_404_mw {
        // Optimization 9 & Round 13: Zero-context fused 404 (static headers + auth guards)
        let mut sorted_mws: Vec<_> = app.middlewares.iter().collect();
        sorted_mws.sort_by_key(|m| m.order);

        let mut parsed_entries: Vec<(&str, StaticHeaderMw)> = Vec::new();
        for mw in &sorted_mws {
            for h in &mw.handlers {
                if let Some(m) = handler_code_map
                    .get(&h.id)
                    .and_then(|mc| extract_static_header_middleware(mc, &official_mw))
                {
                    parsed_entries.push((mw.path.raw.as_str(), m));
                }
            }
        }

        // Emit any auth guards (bearerAuth / basicAuth) in middleware order with outer global post headers
        for (i, (mw_path, mw_val)) in parsed_entries.iter().enumerate() {
            if mw_val.bearer_tokens.is_empty() && mw_val.basic_auths.is_empty() {
                continue;
            }
            let mut guards = Vec::new();
            for tok in &mw_val.bearer_tokens {
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
                h.insert("www-authenticate".to_string(), "Bearer realm=\"\"".to_string());
                for (op, outer) in parsed_entries[..i].iter().rev() {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.post {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                        for k in &outer.post_delete {
                            h.remove(&k.to_ascii_lowercase());
                        }
                    }
                }
                let idx = header_pool.intern(401, h);
                let expected = format!("Bearer {tok}");
                guards.push(format!(
                    "if (request.headers.get(\"authorization\") !== {expected:?}) return new Response(\"Unauthorized\", __HDR_{idx});"
                ));
            }
            for ba in &mw_val.basic_auths {
                let mut h = BTreeMap::new();
                h.insert("content-type".to_string(), "text/plain; charset=UTF-8".to_string());
                let escaped_realm = ba.realm.replace('\\', "\\\\").replace('"', "\\\"");
                h.insert(
                    "www-authenticate".to_string(),
                    format!("Basic realm=\"{escaped_realm}\""),
                );
                for (op, outer) in parsed_entries[..i].iter().rev() {
                    if *op == "*" || *op == "/*" {
                        for (k, v) in &outer.post {
                            h.insert(k.to_ascii_lowercase(), v.clone());
                        }
                        for k in &outer.post_delete {
                            h.remove(&k.to_ascii_lowercase());
                        }
                    }
                }
                let idx = header_pool.intern(401, h);
                let expected_full = format!("Basic {}", ba.expected_b64);
                let expected_b64 = &ba.expected_b64;
                let msg = &ba.invalid_message;
                guards.push(format!(
                    "{{ const __ba = request.headers.get(\"authorization\"); if (__ba !== {expected_full:?} && (!__ba || !/^ *basic +[^ ]+ *$/i.test(__ba) || __ba.trim().slice(5).trim() !== {expected_b64:?})) return new Response({msg:?}, __HDR_{idx}); }}"
                ));
            }
            let guard_block = guards.join(" ");
            if *mw_path == "*" || *mw_path == "/*" {
                out.push_str(&format!("    {guard_block}\n"));
            } else if let Some(prefix) = mw_path.strip_suffix("/*") {
                let prefix_slash = format!("{prefix}/");
                out.push_str(&format!(
                    "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {{ {guard_block} }}\n"
                ));
            } else {
                out.push_str(&format!(
                    "    if (pathname === {mw_path:?}) {{ {guard_block} }}\n"
                ));
            }
        }

        let header_only_mws: Vec<&StaticHeaderMw> = parsed_entries
            .iter()
            .filter(|(_, m)| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
            .map(|(_, m)| m)
            .collect();
        let all_hdr_global = parsed_entries
            .iter()
            .filter(|(_, m)| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
            .all(|(p, _)| *p == "*" || *p == "/*");

        if header_only_mws.is_empty() {
            out.push_str("    return new Response(\"404 Not Found\", __NOT_FOUND_404);\n");
        } else {
            let owned_hdr_mws: Vec<StaticHeaderMw> = parsed_entries
                .into_iter()
                .filter(|(_, m)| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty())
                .map(|(_, m)| m)
                .collect();
            let headers = fuse_static_mws_headers(&owned_hdr_mws, Some("text/plain; charset=UTF-8"));
            let idx = header_pool.intern(404, headers);
            if all_hdr_global {
                out.push_str(&format!(
                    "    return new Response(\"404 Not Found\", __HDR_{idx});\n"
                ));
            } else {
                for mw in &sorted_mws {
                    if mw.path.raw == "*" || mw.path.raw == "/*" {
                        out.push_str(&format!(
                            "    return new Response(\"404 Not Found\", __HDR_{idx});\n"
                        ));
                        break;
                    } else if let Some(prefix) = mw.path.raw.strip_suffix("/*") {
                        let prefix_slash = format!("{prefix}/");
                        out.push_str(&format!(
                            "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) return new Response(\"404 Not Found\", __HDR_{idx});\n"
                        ));
                    } else {
                        out.push_str(&format!(
                            "    if (pathname === {:?}) return new Response(\"404 Not Found\", __HDR_{idx});\n",
                            mw.path.raw
                        ));
                    }
                }
                out.push_str("    return new Response(\"404 Not Found\", __NOT_FOUND_404);\n");
            }
        }
    } else if app.middlewares.iter().all(|m| m.path.raw == "*" || m.path.raw == "/*") {
        let idx = chain_pool.intern(&global_mw_ids);
        out.push_str(&format!(
            "    return __pyris_compose_head(__CH_{idx}, new __PyrisContext(request, pathname, env, executionCtx){nf_head_suffix});\n"
        ));
    } else {
        out.push_str("    let __nfMws = null;\n");
        let mut sorted_mws: Vec<_> = app.middlewares.iter().collect();
        sorted_mws.sort_by_key(|m| m.order);
        for mw in sorted_mws {
            let push_stmts: String = mw
                .handlers
                .iter()
                .map(|h| format!("(__nfMws ??= []).push({});", h.id))
                .collect::<Vec<_>>()
                .join(" ");
            if mw.path.raw == "*" || mw.path.raw == "/*" {
                out.push_str(&format!("    {push_stmts}\n"));
            } else if let Some(prefix) = mw.path.raw.strip_suffix("/*") {
                let prefix_slash = format!("{prefix}/");
                out.push_str(&format!(
                    "    if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {{ {push_stmts} }}\n"
                ));
            } else {
                out.push_str(&format!(
                    "    if (pathname === {:?}) {{ {push_stmts} }}\n",
                    mw.path.raw
                ));
            }
        }
        if app.not_found.is_none() {
            out.push_str(&format!(
                "    return __nfMws === null ? new Response(\"404 Not Found\", __NOT_FOUND_404) : __pyris_compose_head(__nfMws, new __PyrisContext(request, pathname, env, executionCtx){nf_head_suffix});\n"
            ));
        } else {
            out.push_str("    const __nfC = new __PyrisContext(request, pathname, env, executionCtx);\n");
            out.push_str(&format!(
                "    return __nfMws === null ? __pyris_not_found(__nfC) : __pyris_compose_head(__nfMws, __nfC{nf_head_suffix});\n"
            ));
        }
    }

    if features.needs_fetch_try {
        out.push_str("  } catch (err) {\n");
        if let Some(oe_inlined) = can_inline_on_error(app, jsx_ctx) {
            emit_inlined_response_with_mws(out, "    ", &oe_inlined, &[], false, header_pool, "");
        } else if features.needs_context {
            out.push_str("    return __pyris_on_error(err, new __PyrisContext(request, pathname, env, executionCtx));\n");
        } else {
            out.push_str("    return (err && typeof err.getResponse === \"function\") ? err.getResponse() : new Response(\"Internal Server Error\", { status: 500 });\n");
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");
}

fn emit_runtime(out: &mut String, f: &RuntimeFeatures) {
    if f.needs_single {
        out.push_str("const __pyris_noop_next = () => {};\n");
    }
    if f.needs_json_const {
        out.push_str("const __JSON_200 = { status: 200, headers: { \"content-type\": \"application/json; charset=UTF-8\" } };\n");
    }
    if f.needs_html_const {
        out.push_str("const __HTML_200 = { status: 200, headers: { \"content-type\": \"text/html; charset=UTF-8\" } };\n");
    }

    if f.req_param {
        out.push_str(r#"
function __pyris_decode(v) {
  if (v === undefined || v.indexOf("%") === -1) return v;
  try { return decodeURIComponent(v); } catch { return v; }
}
"#);
    }
    if f.needs_jstr {
        out.push_str(r#"
function __pyris_jstr(s) {
  for (let i = 0, n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c <= 92 && (c < 32 || c === 34 || c === 92)) return JSON.stringify(s);
  }
  return '"' + s + '"';
}
"#);
    }
    if f.needs_jstr_dec {
        out.push_str(r#"
function __pyris_jstr_dec_slow(s) {
  if (s.indexOf("%") !== -1) { try { s = decodeURIComponent(s); } catch {} }
  return JSON.stringify(s).slice(1, -1);
}
function __pyris_jstr_dec(s) {
  for (let i = 0, n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c <= 92 && (c < 32 || c === 34 || c === 37 || c === 92)) return __pyris_jstr_dec_slow(s);
  }
  return s;
}
"#);
    }
    if f.needs_hesc {
        out.push_str(r#"
function __pyris_hesc_slow(s, i) {
  let r = s.slice(0, i), l = i;
  for (let n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c > 62) continue;
    let e;
    if (c === 38) e = "&amp;";
    else if (c === 60) e = "&lt;";
    else if (c === 62) e = "&gt;";
    else if (c === 34) e = "&quot;";
    else if (c === 39) e = "&#39;";
    else continue;
    r += s.slice(l, i) + e;
    l = i + 1;
  }
  return l < s.length ? r + s.slice(l) : r;
}
function __pyris_hesc(s) {
  if (typeof s !== "string") s = String(s);
  for (let i = 0, n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c <= 62 && (c === 34 || c === 38 || c === 39 || c === 60 || c === 62)) return __pyris_hesc_slow(s, i);
  }
  return s;
}
"#);
    }
    if f.needs_hchild {
        out.push_str(r#"
function __pyris_hchild(v) {
  if (typeof v === "string") {
    for (let i = 0, n = v.length; i < n; i++) {
      const c = v.charCodeAt(i);
      if (c <= 62 && (c === 34 || c === 38 || c === 39 || c === 60 || c === 62)) return __pyris_hesc_slow(v, i);
    }
    return v;
  }
  if (v == null || typeof v === "boolean") return "";
  if (typeof v === "number") return "" + v;
  if (Array.isArray(v)) {
    let r = "";
    for (let i = 0; i < v.length; i++) r += __pyris_hchild(v[i]);
    return r;
  }
  return String(v);
}
"#);
    }
    if f.needs_hesc_dec {
        out.push_str(r#"
function __pyris_hesc_dec_slow(s) {
  if (s.indexOf("%") !== -1) { try { s = decodeURIComponent(s); } catch {} }
  return __pyris_hesc(s);
}
function __pyris_hesc_dec(s) {
  for (let i = 0, n = s.length; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c <= 62 && (c === 34 || c === 37 || c === 38 || c === 39 || c === 60 || c === 62)) return __pyris_hesc_dec_slow(s);
  }
  return s;
}
"#);
    }
    if f.needs_hmap {
        out.push_str(r#"
function __pyris_hmap(a, f) {
  let r = "";
  for (let i = 0, n = a.length; i < n; i++) r += f(a[i], i);
  return r;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Digits) {
        out.push_str(r#"
function __pyris_is_digits(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return false;
  }
  return true;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Hex) {
        out.push_str(r#"
function __pyris_is_hex(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102))) return false;
  }
  return true;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::HexLower) {
        out.push_str(r#"
function __pyris_is_hex_lower(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return false;
  }
  return true;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Slug) {
        out.push_str(r#"
function __pyris_is_slug(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 45)) return false;
  }
  return true;
}
"#);
    }
    if f.inline_char_classes.contains(&InlineCharClass::Word) {
        out.push_str(r#"
function __pyris_is_word(s) {
  const n = s.length;
  if (n === 0) return false;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95)) return false;
  }
  return true;
}
"#);
    }
    if f.needs_query_helper {
        out.push_str(r#"
function __pyris_query(url, qs, key) {
  if (qs === -1) return undefined;
  const len = url.length;
  const klen = key.length;
  let pos = qs + 1;
  while (pos <= len) {
    let amp = url.indexOf("&", pos);
    if (amp === -1) amp = len;
    const eq = url.indexOf("=", pos);
    const kEnd = eq !== -1 && eq < amp ? eq : amp;
    if (kEnd - pos === klen && url.startsWith(key, pos)) {
      if (eq === -1 || eq >= amp) return "";
      const raw = url.slice(eq + 1, amp);
      if (raw.indexOf("%") === -1 && raw.indexOf("+") === -1) return raw;
      try { return decodeURIComponent(raw.replace(/\+/g, " ")); } catch { return raw; }
    }
    pos = amp + 1;
  }
  return undefined;
}
"#);
    }

    if f.needs_context {
        if f.needs_request {
            out.push_str("\nclass __PyrisRequest {\n  constructor(raw, path, params, routePath) {\n    this.raw = raw;\n    this.path = path;\n    this._p = params;\n");
            if f.req_route_meta {
                out.push_str("    this._routePath = routePath || \"\";\n");
            }
            if f.req_query {
                out.push_str("    this._url = null;\n");
            }
            if f.req_validated {
                out.push_str("    this._validated = null;\n");
            }
            if f.req_validated || f.req_parse_body {
                out.push_str("    this.bodyCache = {};\n");
            }
            out.push_str("  }\n  get method() { return this.raw.method; }\n  get url() { return this.raw.url; }\n");
            if f.req_route_meta {
                out.push_str("  get routePath() { return this._routePath; }\n  get matchedRoutes() { return this._routePath ? [{ path: this._routePath, method: this.raw.method, basePath: \"\" }] : []; }\n");
            }

            if f.req_param {
                out.push_str(r#"  param(key) {
    const p = this._p;
    if (key === undefined) {
      if (!p) return {};
      const out = {};
      for (const k in p) out[k] = __pyris_decode(p[k]);
      return out;
    }
    return p ? __pyris_decode(p[key]) : undefined;
  }
"#);
            }
            if f.req_validated {
                out.push_str(r#"  addValidatedData(target, data) {
    if (this._validated === null) this._validated = {};
    this._validated[target] = data;
  }
  valid(target) {
    return this._validated ? this._validated[target] : undefined;
  }
"#);
            }
            if f.req_parse_body {
                out.push_str(r#"  async parseBody() {
    const ct = this.raw.headers.get("content-type") || "";
    const out = {};
    if (ct.includes("multipart/form-data") || ct.includes("application/x-www-form-urlencoded")) {
      const fd = this.bodyCache.formData ? await this.bodyCache.formData : await this.raw.formData();
      this.bodyCache.formData = fd;
      fd.forEach((value, key) => {
        if (key in out) {
          if (Array.isArray(out[key])) out[key].push(value);
          else out[key] = [out[key], value];
        } else {
          out[key] = value;
        }
      });
    }
    return out;
  }
"#);
            }
            if f.req_query {
                out.push_str(r#"  _searchParams() {
    if (this._url === null) this._url = new URL(this.raw.url);
    return this._url.searchParams;
  }
  query(key) {
    const sp = this._searchParams();
    if (key === undefined) {
      const obj = {};
      for (const [k, v] of sp.entries()) {
        if (!(k in obj)) obj[k] = v;
      }
      return obj;
    }
    const v = sp.get(key);
    return v === null ? undefined : v;
  }
  queries(key) {
    const sp = this._searchParams();
    if (key === undefined) {
      const obj = {};
      for (const k of sp.keys()) obj[k] = sp.getAll(k);
      return obj;
    }
    return sp.getAll(key);
  }
"#);
            }
            if f.req_header {
                out.push_str(r#"  header(name) {
    if (name === undefined) {
      const obj = {};
      this.raw.headers.forEach((v, k) => { obj[k.toLowerCase()] = v; });
      return obj;
    }
    const v = this.raw.headers.get(name);
    return v === null ? undefined : v;
  }
"#);
            }
            if f.req_body {
                out.push_str(r#"  json() { return this.raw.json(); }
  text() { return this.raw.text(); }
  arrayBuffer() { return this.raw.arrayBuffer(); }
  blob() { return this.raw.blob(); }
  formData() { return this.raw.formData(); }
"#);
            }
            out.push_str("}\n");
        }

        // Optimization 26: Trim unused fields from __PyrisContext constructor for smaller hidden class
        out.push_str("\nclass __PyrisContext {\n  constructor(raw, path, env, executionCtx) {\n    this._raw = raw;\n    this._path = path;\n");
        if f.req_param {
            out.push_str("    this._p = null;\n");
        }
        if f.req_route_meta {
            out.push_str("    this._routePath = \"\";\n");
        }
        if f.needs_request {
            out.push_str("    this._req = null;\n");
        }
        out.push_str("    this.env = env;\n    this.executionCtx = executionCtx;\n    this.finalized = false;\n    this._status = 200;\n    this._headers = null;\n    this._res = null;\n");
        if f.ctx_var {
            out.push_str("    this._var = null;\n");
        }
        out.push_str("  }\n");
        if f.needs_request {
            out.push_str(r#"  get req() {
    if (this._req === null) {
      this._req = new __PyrisRequest(this._raw, this._path, this._p, this._routePath);
    }
    return this._req;
  }
"#);
        }
        out.push_str(r#"  get res() {
    if (this._res === null) {
      this._res = new Response(null, { status: 404 });
    }
    return this._res;
  }
  set res(val) {
"#);
        if f.ctx_header_merge {
            out.push_str(r#"    if (this._res !== null && this._res !== val && val instanceof Response) {
      val = this._mergeExistingHeaders(val);
    }
"#);
        }
        out.push_str("    this._res = val;\n    this.finalized = true;\n  }\n");

        if f.ctx_header_merge {
            out.push_str(r#"  _mergeExistingHeaders(val) {
    let hasAny = false;
    this._res.headers.forEach(() => { hasAny = true; });
    if (!hasAny) return val;
    let headers = val.headers;
    try {
      this._res.headers.forEach((v, k) => {
        if (!headers.has(k)) headers.set(k, v);
      });
      return val;
    } catch {
      const cloned = new Headers(headers);
      this._res.headers.forEach((v, k) => {
        if (!cloned.has(k)) cloned.set(k, v);
      });
      return new Response(val.body, {
        status: val.status,
        statusText: val.statusText,
        headers: cloned,
      });
    }
  }
"#);
        }

        if f.req_param && f.needs_request {
            out.push_str("  param(key) { return this.req.param(key); }\n");
        }
        out.push_str("  status(code) { this._status = code; }\n");

        if f.ctx_header_merge {
            out.push_str(r#"  header(name, value, options) {
    if (this.finalized && this._res) {
      let headers = this._res.headers;
      try {
        if (value === undefined) headers.delete(name);
        else if (options && options.append) headers.append(name, value);
        else headers.set(name, value);
      } catch {
        const cloned = new Headers(headers);
        if (value === undefined) cloned.delete(name);
        else if (options && options.append) cloned.append(name, value);
        else cloned.set(name, value);
        this._res = new Response(this._res.body, {
          status: this._res.status,
          statusText: this._res.statusText,
          headers: cloned,
        });
      }
      return;
    }
    if (value === undefined) {
      if (this._headers) this._headers.delete(name);
      return;
    }
    if (this._headers === null) this._headers = new Headers();
    if (options && options.append) this._headers.append(name, value);
    else this._headers.set(name, value);
  }
"#);
        }

        if f.ctx_new_response {
            out.push_str(r#"  newResponse(data, arg, headers) {
    const status = typeof arg === "number" ? arg : (arg && arg.status) ?? this._status;
    const extra = typeof arg === "object" && arg !== null && "headers" in arg ? arg.headers : headers;
    const h = this._headers ? new Headers(this._headers) : new Headers();
    if (extra) {
      const eh = extra instanceof Headers ? extra : new Headers(extra);
      eh.forEach((v, k) => h.set(k, v));
    }
    const res = new Response(data, { status, headers: h });
    this._res = res;
    this.finalized = true;
    return res;
  }
"#);
        }

        if f.ctx_var {
            out.push_str(r#"  set(key, value) {
    if (this._var === null) this._var = new Map();
    this._var.set(key, value);
  }
  get(key) {
    return this._var ? this._var.get(key) : undefined;
  }
  get var() {
    return this._var ? Object.fromEntries(this._var) : {};
  }
"#);
        }

        out.push_str(r#"  _buildHeaders(contentType, extra) {
    const h = this._headers ? new Headers(this._headers) : new Headers();
    if (contentType && !h.has("content-type")) h.set("content-type", contentType);
    if (extra) {
      for (const [k, v] of Object.entries(extra)) h.set(k, v);
    }
    return h;
  }
  _finalize(res) {
"#);
        if f.ctx_header_merge {
            out.push_str("    if (this._res !== null && this._res !== res) res = this._mergeExistingHeaders(res);\n");
        }
        out.push_str("    this._res = res;\n    this.finalized = true;\n    return res;\n  }\n");

        if f.ctx_body {
            out.push_str(r#"  body(data, status, headers) {
    const st = status ?? this._status;
    const res = this._headers === null && headers === undefined
      ? new Response(data, { status: st })
      : new Response(data, { status: st, headers: this._buildHeaders(null, headers) });
    return this._finalize(res);
  }
"#);
        }
        if f.ctx_text {
            out.push_str(r#"  text(data, status, headers) {
    const st = status ?? this._status;
    const res = this._headers === null && headers === undefined
      ? (st === 200 ? new Response(data) : new Response(data, { status: st }))
      : new Response(data, { status: st, headers: this._buildHeaders("text/plain; charset=UTF-8", headers) });
    return this._finalize(res);
  }
"#);
        }
        if f.ctx_json {
            out.push_str(r#"  json(data, status, headers) {
    const st = status ?? this._status;
    const body = JSON.stringify(data);
    const res = this._headers === null && headers === undefined
      ? (st === 200 ? new Response(body, __JSON_200) : new Response(body, { status: st, headers: __JSON_200.headers }))
      : new Response(body, { status: st, headers: this._buildHeaders("application/json; charset=UTF-8", headers) });
    return this._finalize(res);
  }
"#);
        }
        if f.ctx_html {
            out.push_str(r#"  html(data, status, headers) {
    if (data && typeof data === "object" && typeof data.then === "function") {
      return data.then((resolved) => this.html(resolved, status, headers));
    }
    const body = typeof data === "string" ? data : (data == null ? "" : data.toString());
    if (body && typeof body === "object" && typeof body.then === "function") {
      return body.then((resolved) => this.html(resolved, status, headers));
    }
    const st = status ?? this._status;
    const res = this._headers === null && headers === undefined
      ? (st === 200 ? new Response(body, __HTML_200) : new Response(body, { status: st, headers: __HTML_200.headers }))
      : new Response(body, { status: st, headers: this._buildHeaders("text/html; charset=UTF-8", headers) });
    return this._finalize(res);
  }
"#);
        }
        if f.ctx_render {
            out.push_str(r#"  setRenderer(renderer) {
    this._renderer = renderer;
  }
  setLayout(layout) {
    this._layout = layout;
  }
  getLayout() {
    return this._layout;
  }
  render(content, ...args) {
    if (this._renderer) return this._renderer(content, ...args);
    return this.html(content);
  }
"#);
        }
        if f.ctx_redirect {
            out.push_str(r#"  redirect(location, status = 302) {
    const h = this._headers ? new Headers(this._headers) : new Headers();
    h.set("location", location);
    return this._finalize(new Response(null, { status, headers: h }));
  }
"#);
        }
        if f.ctx_not_found {
            out.push_str("  notFound() {\n    return __pyris_not_found(this);\n  }\n");
        }
        out.push_str("}\n");
    }

    if f.needs_head_helper {
        out.push_str(r#"
function __pyris_to_head(res) {
  return new Response(null, { status: res.status, headers: res.headers });
}
"#);
    }

    if f.needs_single {
        if f.needs_head_helper {
            out.push_str(r#"
function __pyris_single(r, c, isHead) {
  if (r instanceof Response) {
    return isHead ? __pyris_to_head(r) : r;
  }
  if (r && typeof r.then === "function") {
    return r.then(
      (resolved) => {
        const out = resolved instanceof Response ? resolved : (c.finalized ? c.res : __pyris_not_found(c));
        return isHead ? __pyris_to_head(out) : out;
      },
      (err) => __pyris_on_error(err, c),
    );
  }
  const out = c.finalized ? c.res : __pyris_not_found(c);
  return isHead ? __pyris_to_head(out) : out;
}
"#);
        } else {
            out.push_str(r#"
function __pyris_single(r, c) {
  if (r instanceof Response) return r;
  if (r && typeof r.then === "function") {
    return r.then(
      (resolved) => (resolved instanceof Response ? resolved : (c.finalized ? c.res : __pyris_not_found(c))),
      (err) => __pyris_on_error(err, c),
    );
  }
  return c.finalized ? c.res : __pyris_not_found(c);
}
"#);
        }
    }

    if f.needs_compose2 {
        let head_param = if f.needs_head_helper { ", isHead" } else { "" };
        let finish_expr = if f.needs_head_helper {
            "(isHead ? __pyris_to_head(c.res) : c.res)"
        } else {
            "c.res"
        };
        out.push_str(&format!(r#"
function __pyris_compose2(h0, h1, c{head_param}) {{
  let called = false;
  const run1 = () => {{
    if (called) throw new Error("next() called multiple times");
    called = true;
    const r1 = h1(c, () => {{
      if (!c.finalized) {{
        const nf = __pyris_not_found(c);
        if (nf && typeof nf.then === "function") return nf.then((r) => {{ if (r instanceof Response) c.res = r; }});
        if (nf instanceof Response) c.res = nf;
      }}
    }});
    if (r1 && typeof r1.then === "function") return r1.then((r) => {{ if (r instanceof Response) c.res = r; }});
    if (r1 instanceof Response) c.res = r1;
  }};
  try {{
    const r0 = h0(c, run1);
    if (r0 && typeof r0.then === "function") {{
      return r0.then(
        (r) => {{ if (r instanceof Response) c.res = r; return {finish_expr}; }},
        (err) => __pyris_on_error(err, c),
      );
    }}
    if (r0 instanceof Response) c.res = r0;
    return {finish_expr};
  }} catch (err) {{
    return __pyris_on_error(err, c);
  }}
}}
"#));
    }

    if f.needs_compose {
        let head_param = if f.needs_head_helper { ", isHead" } else { "" };
        let finish_expr = if f.needs_head_helper {
            "(isHead ? __pyris_to_head(c.res) : c.res)"
        } else {
            "c.res"
        };
        out.push_str(&format!(r#"
function __pyris_compose_head(handlers, c{head_param}) {{
  let index = -1;
  function dispatch(i) {{
    if (i <= index) throw new Error("next() called multiple times");
    index = i;
    if (i >= handlers.length) {{
      if (!c.finalized) {{
        const nf = __pyris_not_found(c);
        if (nf && typeof nf.then === "function") {{
          return nf.then((r) => {{ if (r instanceof Response) c.res = r; }});
        }}
        if (nf instanceof Response) c.res = nf;
      }}
      return;
    }}
    const fn = handlers[i];
    const res = fn(c, () => dispatch(i + 1));
    if (res && typeof res.then === "function") {{
      return res.then((r) => {{ if (r instanceof Response) c.res = r; }});
    }}
    if (res instanceof Response) c.res = res;
  }}
  try {{
    const p = dispatch(0);
    if (p && typeof p.then === "function") {{
      return p.then(
        () => {finish_expr},
        (err) => __pyris_on_error(err, c),
      );
    }}
    return {finish_expr};
  }} catch (err) {{
    return __pyris_on_error(err, c);
  }}
}}
"#));
    }

    out.push_str(r#"
function __pyris_request(input, requestInit, env, executionCtx) {
  let req;
  if (input instanceof Request) {
    req = requestInit ? new Request(input, requestInit) : input;
  } else {
    const url = typeof input === "string" && input.startsWith("/")
      ? "http://localhost" + input
      : input;
    req = new Request(url, requestInit);
  }
  return __pyris_fetch(req, env, executionCtx);
}
"#);
}

const DYNAMIC_FALLBACK_RUNTIME_JS: &str = r#"class __PyrisFallbackRouter {
  constructor() {
    this._routes = [];
  }
  _add(method, path, handlers) {
    const p = path.startsWith("/") || path === "*" ? path : "/" + path;
    const segs = p === "/" ? [] : p.slice(1).split("/");
    this._routes.push({ method: method.toUpperCase(), path: p, segs, handlers });
  }
  attach(app) {
    const self = this;
    for (const m of ["get", "post", "put", "delete", "patch", "options", "all"]) {
      app[m] = (path, ...handlers) => { self._add(m, path, handlers); return app; };
    }
    app.on = (methods, paths, ...handlers) => {
      const ms = Array.isArray(methods) ? methods : [methods];
      const ps = Array.isArray(paths) ? paths : [paths];
      for (const m of ms) for (const p of ps) self._add(m, p, handlers);
      return app;
    };
    return app;
  }
  dispatch(method, pathname, c, isHead, globalMws) {
    const reqSegs = pathname === "/" ? [] : pathname.slice(1).split("/");
    for (let r = 0; r < this._routes.length; r++) {
      const route = this._routes[r];
      if (route.method !== "ALL" && route.method !== method) continue;
      if (route.path === pathname) {
        const chain = globalMws.length ? globalMws.concat(route.handlers) : route.handlers;
        return chain.length === 1
          ? __pyris_single(chain[0](c, __pyris_noop_next), c, isHead)
          : __pyris_compose_head(chain, c, isHead);
      }
      const segs = route.segs;
      const params = {};
      let ok = true;
      let i = 0;
      for (; i < segs.length; i++) {
        const s = segs[i];
        if (s === "*") break;
        if (i >= reqSegs.length) { ok = false; break; }
        if (s.charCodeAt(0) === 58) {
          params[s.slice(1)] = reqSegs[i];
        } else if (s !== reqSegs[i]) {
          ok = false;
          break;
        }
      }
      if (ok && (i === reqSegs.length || segs[i] === "*")) {
        c._p = params;
        const chain = globalMws.length ? globalMws.concat(route.handlers) : route.handlers;
        return chain.length === 1
          ? __pyris_single(chain[0](c, __pyris_noop_next), c, isHead)
          : __pyris_compose_head(chain, c, isHead);
      }
    }
    return null;
  }
}
"#;
