//! Ahead-of-time lightweight typed RPC client generator (`pyris client`).
//!
//! Generates a zero-dependency, statically typed TypeScript client directly from
//! Pyris's analyzed `AppIR` — inferring both request input schemas (`zValidator`
//! and `hono/validator` across `json`, `query`, `param`, `header`, and `form`)
//! and response JSON return shapes (including `c.req.valid(...)`, local `const`
//! bindings, destructuring, and object spreads) without relying on heavy
//! recursive TypeScript type inference (`hc<AppType>()`).

mod schema;
mod type_infer;

use std::collections::{BTreeMap, HashMap, HashSet};

use schema::{infer_hono_validator_fn, infer_inline_validator_source, lower_schema_source, lower_zod_expr};
use type_infer::{infer_route_json_type, unwrap_parens};

use oxc_allocator::Allocator;
use oxc_ast::ast::{BindingPattern, Expression, PropertyKey, Statement};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::{AppIR, HandlerExpr, HttpMethod, RouteEntry};
use crate::path::PathSegment;

#[derive(Debug, Clone)]
struct ParamSpec {
    name: String,
    ts_type: String,
    optional: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ValidatedTargetType {
    pub(super) input_ts: String,
    pub(super) output_ts: String,
    pub(super) output_fields: Option<BTreeMap<String, (String, bool)>>,
    pub(super) has_required_input: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct RouteInputSpecs {
    json: Option<ValidatedTargetType>,
    query: Option<ValidatedTargetType>,
    param: Option<ValidatedTargetType>,
    header: Option<ValidatedTargetType>,
    form: Option<ValidatedTargetType>,
    body: Option<ValidatedTargetType>,
    pub(super) response: Option<ValidatedTargetType>,
}

impl RouteInputSpecs {
    pub(super) fn get_target(&self, target: &str) -> Option<&ValidatedTargetType> {
        match target {
            "json" => self.json.as_ref(),
            "query" => self.query.as_ref(),
            "param" => self.param.as_ref(),
            "header" => self.header.as_ref(),
            "form" => self.form.as_ref(),
            "body" => self.body.as_ref(),
            _ => None,
        }
    }

    fn set_target(&mut self, target: &str, spec: ValidatedTargetType) {
        match target {
            "json" => self.json = Some(spec),
            "query" => self.query = Some(spec),
            "param" => self.param = Some(spec),
            "header" => self.header = Some(spec),
            "form" => self.form = Some(spec),
            "body" => self.body = Some(spec),
            _ => {}
        }
    }
}

#[derive(Debug, Clone)]
struct EndpointSpec {
    method: String,
    method_key: String,
    raw_path: String,
    params: Vec<ParamSpec>,
    inputs: RouteInputSpecs,
    response_ts_type: String,
}

#[derive(Default)]
struct RouteTreeNode {
    /// HTTP methods registered at this exact path node (keyed by `$get`, `$post`, ...).
    endpoints: BTreeMap<String, EndpointSpec>,
    /// Child path segments (e.g. `"users"`, `":id"`, `":type?"`, `"*"`).
    children: BTreeMap<String, RouteTreeNode>,
}

#[derive(Default)]
pub(super) struct ValidatorBindings {
    zod_validators: HashSet<String>,
    hono_validators: HashSet<String>,
    pub(super) zod_namespaces: HashSet<String>,
    /// Top-level `const SchemaName = <expr source>` definitions from `passthrough_stmts` & `module_scopes`.
    pub(super) schema_defs: HashMap<String, String>,
}

/// Generate a standalone, zero-dependency typed TypeScript RPC client from `AppIR`.
pub fn generate_client_ts(app: &AppIR) -> String {
    let bindings = collect_validator_bindings(app);
    let mut root = RouteTreeNode::default();

    let mut sorted_mws: Vec<_> = app.middlewares.iter().collect();
    sorted_mws.sort_by_key(|m| m.order);

    for route in &app.routes {
        let methods: Vec<&str> = match &route.method {
            HttpMethod::Get => vec!["GET"],
            HttpMethod::Post => vec!["POST"],
            HttpMethod::Put => vec!["PUT"],
            HttpMethod::Delete => vec!["DELETE"],
            HttpMethod::Patch => vec!["PATCH"],
            HttpMethod::Options => vec!["OPTIONS"],
            HttpMethod::Head => vec!["HEAD"],
            HttpMethod::Query => vec!["QUERY"],
            HttpMethod::All => vec!["GET", "POST", "PUT", "PATCH", "DELETE"],
            HttpMethod::Custom(m) => vec![m.as_str()],
        };

        let inputs = infer_route_input_specs(route, &sorted_mws, &bindings);
        let mut params = extract_path_params(&route.path.segments);
        if let Some(p_spec) = &inputs.param {
            if let Some(fields) = &p_spec.output_fields {
                for p in &mut params {
                    if let Some((ty, opt)) = fields.get(&p.name) {
                        // URL path params serialize via `String(val)`, so widen refined primitive/literal input types
                        p.ts_type = p_spec
                            .input_fields_lookup(&p.name)
                            .unwrap_or_else(|| ty.clone());
                        if *opt {
                            p.optional = true;
                        }
                    }
                }
            }
        }
        let response_ts_type = infer_route_json_type(route, &inputs);

        for verb in methods {
            let method_key = format!("${}", verb.to_ascii_lowercase());
            let node = get_or_create_node(&mut root, &route.path.segments);
            // Preserve first registration if duplicate method+path exists
            node.endpoints.entry(method_key.clone()).or_insert_with(|| EndpointSpec {
                method: verb.to_string(),
                method_key,
                raw_path: route.path.raw.clone(),
                params: params.clone(),
                inputs: inputs.clone(),
                response_ts_type: response_ts_type.clone(),
            });
        }
    }

    let mut out = String::with_capacity(4096);
    out.push_str("// Auto-generated by Pyris AOT RPC Client Generator — do not edit manually.\n");
    out.push_str("// Zero-dependency, Web Standards fetch client with O(1) TypeScript types.\n\n");

    out.push_str("export interface PyrisClientOptions {\n");
    out.push_str("  fetch?: typeof fetch;\n");
    out.push_str("  headers?: Record<string, string> | (() => Record<string, string> | Promise<Record<string, string>>);\n");
    out.push_str("}\n\n");

    out.push_str("export interface PyrisResponse<T = unknown> extends Response {\n");
    out.push_str("  json(): Promise<T>;\n");
    out.push_str("}\n\n");

    out.push_str("type PyrisQuery = Record<string, string | number | boolean | (string | number | boolean)[] | undefined>;\n\n");

    // Emit concrete TypeScript interface for the client tree
    out.push_str("export interface PyrisClient {\n");
    emit_node_ts_type(&root, 1, &mut out);
    out.push_str("}\n\n");

    // Emit compact runtime helpers
    out.push_str("function __buildUrl(\n");
    out.push_str("  baseUrl: string,\n");
    out.push_str("  template: string,\n");
    out.push_str("  param?: Record<string, string | number | boolean | undefined>,\n");
    out.push_str("  query?: PyrisQuery,\n");
    out.push_str("): string {\n");
    out.push_str("  let path = template;\n");
    out.push_str("  if (param) {\n");
    out.push_str("    path = path.replace(/\\/:([A-Za-z0-9_]+)(?:\\{[^}]*\\})?(\\?)?/g, (_m, name: string, opt: string) => {\n");
    out.push_str("      const val = param[name];\n");
    out.push_str("      if (val === undefined || val === null) return opt ? \"\" : `/:${name}`;\n");
    out.push_str("      return \"/\" + encodeURIComponent(String(val));\n");
    out.push_str("    });\n");
    out.push_str("    path = path.replace(/:([A-Za-z0-9_]+)(?:\\{[^}]*\\})?/g, (_m, name: string) => {\n");
    out.push_str("      const val = param[name];\n");
    out.push_str("      return val === undefined || val === null ? `:${name}` : encodeURIComponent(String(val));\n");
    out.push_str("    });\n");
    out.push_str("  } else {\n");
    out.push_str("    path = path.replace(/\\/:[A-Za-z0-9_]+(?:\\{[^}]*\\})?\\?/g, \"\");\n");
    out.push_str("  }\n");
    out.push_str("  const base = baseUrl.endsWith(\"/\") ? baseUrl.slice(0, -1) : baseUrl;\n");
    out.push_str("  let url = base + (path.startsWith(\"/\") ? path : \"/\" + path);\n");
    out.push_str("  if (query) {\n");
    out.push_str("    const sp = new URLSearchParams();\n");
    out.push_str("    for (const [k, v] of Object.entries(query)) {\n");
    out.push_str("      if (v === undefined) continue;\n");
    out.push_str("      if (Array.isArray(v)) {\n");
    out.push_str("        for (const item of v) sp.append(k, String(item));\n");
    out.push_str("      } else {\n");
    out.push_str("        sp.append(k, String(v));\n");
    out.push_str("      }\n");
    out.push_str("    }\n");
    out.push_str("    const qs = sp.toString();\n");
    out.push_str("    if (qs) url += (url.includes(\"?\") ? \"&\" : \"?\") + qs;\n");
    out.push_str("  }\n");
    out.push_str("  return url;\n");
    out.push_str("}\n\n");

    out.push_str("export function createClient(baseUrl: string, options: PyrisClientOptions = {}): PyrisClient {\n");
    out.push_str("  const customFetch = options.fetch ?? globalThis.fetch;\n");
    out.push_str("  async function __req<T>(\n");
    out.push_str("    method: string,\n");
    out.push_str("    template: string,\n");
    out.push_str("    args?: { param?: Record<string, string | number | boolean | undefined>; query?: PyrisQuery; json?: unknown; form?: Record<string, string | Blob>; headers?: Record<string, string>; init?: RequestInit },\n");
    out.push_str("  ): Promise<PyrisResponse<T>> {\n");
    out.push_str("    const url = __buildUrl(baseUrl, template, args?.param, args?.query);\n");
    out.push_str("    const baseHeaders = typeof options.headers === \"function\" ? await options.headers() : (options.headers ?? {});\n");
    out.push_str("    const headers: Record<string, string> = { ...baseHeaders, ...(args?.headers ?? {}) };\n");
    out.push_str("    let body = args?.init?.body;\n");
    out.push_str("    if (args && \"json\" in args && args.json !== undefined) {\n");
    out.push_str("      if (!(\"content-type\" in headers) && !(\"Content-Type\" in headers)) {\n");
    out.push_str("        headers[\"Content-Type\"] = \"application/json\";\n");
    out.push_str("      }\n");
    out.push_str("      body = JSON.stringify(args.json);\n");
    out.push_str("    } else if (args && \"form\" in args && args.form !== undefined) {\n");
    out.push_str("      const sp = new URLSearchParams();\n");
    out.push_str("      for (const [k, v] of Object.entries(args.form)) {\n");
    out.push_str("        if (v !== undefined) sp.append(k, String(v));\n");
    out.push_str("      }\n");
    out.push_str("      if (!(\"content-type\" in headers) && !(\"Content-Type\" in headers)) {\n");
    out.push_str("        headers[\"Content-Type\"] = \"application/x-www-form-urlencoded\";\n");
    out.push_str("      }\n");
    out.push_str("      body = sp.toString();\n");
    out.push_str("    }\n");
    out.push_str("    return customFetch(url, { ...(args?.init ?? {}), method, headers, body }) as Promise<PyrisResponse<T>>;\n");
    out.push_str("  }\n\n");

    out.push_str("  return {\n");
    emit_node_runtime(&root, 2, &mut out);
    out.push_str("  };\n");
    out.push_str("}\n");

    out
}

impl ValidatedTargetType {
    pub(super) fn input_fields_lookup(&self, field: &str) -> Option<String> {
        let alloc = Allocator::default();
        let src = format!("type __T = {};", self.input_ts);
        let parsed = Parser::new(&alloc, &src, SourceType::ts()).parse();
        if !parsed.diagnostics.is_empty() {
            return None;
        }
        if let Some(Statement::TSTypeAliasDeclaration(alias)) = parsed.program.body.first() {
            if let oxc_ast::ast::TSType::TSTypeLiteral(lit) = &alias.type_annotation {
                for m in &lit.members {
                    if let oxc_ast::ast::TSSignature::TSPropertySignature(ps) = m {
                        let k = match &ps.key {
                            PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str()
                            }
                            _ => None,
                        };
                        if k == Some(field) {
                            if let Some(ann) = &ps.type_annotation {
                                let sp = ann.type_annotation.span();
                                return Some(src[sp.start as usize..sp.end as usize].to_string());
                            }
                        }
                    }
                }
            }
        }
        None
    }
}

fn collect_validator_bindings(app: &AppIR) -> ValidatorBindings {
    use oxc_ast::ast::ImportDeclarationSpecifier;
    let mut b = ValidatorBindings::default();
    b.zod_validators.insert("zValidator".to_string());
    b.hono_validators.insert("validator".to_string());
    b.zod_namespaces.insert("z".to_string());

    for imp in &app.passthrough_imports {
        let alloc = Allocator::default();
        let parsed = Parser::new(&alloc, imp, SourceType::mjs()).parse();
        if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
            continue;
        }
        let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
            continue;
        };
        let Some(src) = decl.source.value.as_str() else {
            continue;
        };
        let Some(specs) = &decl.specifiers else {
            continue;
        };
        for sp in specs {
            match sp {
                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                    let imported = s.imported.name().as_str();
                    let local = s.local.name.as_str();
                    if src == "@hono/zod-validator" && imported == "zValidator" {
                        b.zod_validators.insert(local.to_string());
                    } else if src == "hono/validator" && imported == "validator" {
                        b.hono_validators.insert(local.to_string());
                    } else if (src == "zod" || src.starts_with("zod/")) && imported == "z" {
                        b.zod_namespaces.insert(local.to_string());
                    }
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(ns) => {
                    if src == "zod" || src.starts_with("zod/") {
                        b.zod_namespaces.insert(ns.local.name.as_str().to_string());
                    }
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(def) => {
                    if src == "zod" || src.starts_with("zod/") {
                        b.zod_namespaces.insert(def.local.name.as_str().to_string());
                    }
                }
            }
        }
    }

    let mut all_stmts: Vec<&str> = app.passthrough_stmts.iter().map(String::as_str).collect();
    for ms in &app.module_scopes {
        for st in &ms.stmts {
            all_stmts.push(st.as_str());
        }
    }
    for stmt_src in all_stmts {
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
                for d in &vd.declarations {
                    if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&d.id, &d.init) {
                        let sp = init.span();
                        if let Some(expr_src) = normalized.get(sp.start as usize..sp.end as usize) {
                            b.schema_defs
                                .insert(id.name.as_str().to_string(), expr_src.to_string());
                        }
                    }
                }
            }
        }
    }

    b
}

fn infer_route_input_specs(
    route: &RouteEntry,
    sorted_mws: &[&crate::ir::MiddlewareEntry],
    bindings: &ValidatorBindings,
) -> RouteInputSpecs {
    let mut specs = RouteInputSpecs::default();
    let mut candidate_handlers: Vec<&HandlerExpr> = Vec::new();
    for mw in sorted_mws {
        if mw.order < route.order && mw.path.matches_route_pattern(&route.path) {
            for h in &mw.handlers {
                candidate_handlers.push(h);
            }
        }
    }
    if route.handlers.len() > 1 {
        for h in &route.handlers[..route.handlers.len() - 1] {
            candidate_handlers.push(h);
        }
    }

    for h in candidate_handlers {
        let wrapped = format!("({});", h.js_code);
        let alloc = Allocator::default();
        let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
        if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
            continue;
        }
        let Statement::ExpressionStatement(es) = &parsed.program.body[0] else {
            continue;
        };
        let expr = unwrap_parens(&es.expression);
        let Expression::CallExpression(call) = expr else {
            continue;
        };
        let callee_name = match &call.callee {
            Expression::Identifier(id) => Some(id.name.as_str()),
            Expression::StaticMemberExpression(m) => Some(m.property.name.as_str()),
            _ => None,
        };
        let Some(cname) = callee_name else {
            continue;
        };
        if call.arguments.len() < 2 {
            continue;
        }
        let Some(Expression::StringLiteral(target_lit)) =
            call.arguments[0].as_expression().map(unwrap_parens)
        else {
            continue;
        };
        let Some(target) = target_lit.value.as_str() else {
            continue;
        };
        if !matches!(target, "json" | "query" | "param" | "header" | "form") {
            continue;
        }
        let Some(second_arg) = call.arguments[1].as_expression() else {
            continue;
        };

        if bindings.zod_validators.contains(cname) {
            let mut visited = HashSet::new();
            if let Some(zod_ty) = lower_zod_expr(second_arg, bindings, &mut visited) {
                specs.set_target(
                    target,
                    ValidatedTargetType {
                        input_ts: zod_ty.input_ts,
                        output_ts: zod_ty.output_ts,
                        output_fields: zod_ty.output_fields,
                        has_required_input: zod_ty.has_required_input,
                    },
                );
            }
        } else if bindings.hono_validators.contains(cname) {
            if let Some(hv_ty) = infer_hono_validator_fn(target, second_arg) {
                specs.set_target(target, hv_ty);
            }
        }
    }

    // Hono v5 defineHandler Form 2 ({ param, query, header, form, json, body, response })
    for h in &route.handlers {
        let Some(f2) = &h.form2 else {
            continue;
        };
        for (target, schema_src) in &f2.inputs {
            match target.as_str() {
                "param" | "query" | "header" | "form" | "json" => {
                    if let Some(vt) = lower_schema_source(schema_src, bindings)
                        .or_else(|| infer_inline_validator_source(target, schema_src))
                    {
                        specs.set_target(target, vt);
                    }
                }
                "body" => {
                    if let Some(vt) = lower_schema_source(schema_src, bindings)
                        .or_else(|| infer_inline_validator_source("json", schema_src))
                    {
                        specs.body = Some(vt.clone());
                        if specs.json.is_none() && specs.form.is_none() {
                            let mut opt_vt = vt;
                            opt_vt.has_required_input = false;
                            specs.json = Some(opt_vt.clone());
                            specs.form = Some(opt_vt);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(resp_src) = &f2.response {
            if let Some(vt) = lower_schema_source(resp_src, bindings) {
                specs.response = Some(vt);
            }
        }
    }

    specs
}

fn segment_key(seg: &PathSegment) -> String {
    match seg {
        PathSegment::Static(s) => s.clone(),
        PathSegment::Param {
            name, optional, ..
        } => {
            if *optional {
                format!(":{name}?")
            } else {
                format!(":{name}")
            }
        }
        PathSegment::Compound { param_names, .. } => {
            format!(":{}", param_names.join("_"))
        }
        PathSegment::Wildcard => "*".to_string(),
    }
}

fn get_or_create_node<'a>(
    root: &'a mut RouteTreeNode,
    segments: &[PathSegment],
) -> &'a mut RouteTreeNode {
    let mut cur = root;
    for seg in segments {
        let key = segment_key(seg);
        cur = cur.children.entry(key).or_default();
    }
    cur
}

fn extract_path_params(segments: &[PathSegment]) -> Vec<ParamSpec> {
    let mut params = Vec::new();
    for seg in segments {
        match seg {
            PathSegment::Param {
                name, optional, ..
            } => {
                params.push(ParamSpec {
                    name: name.clone(),
                    ts_type: "string".to_string(),
                    optional: *optional,
                });
            }
            PathSegment::Compound { param_names, .. } => {
                for name in param_names {
                    params.push(ParamSpec {
                        name: name.clone(),
                        ts_type: "string".to_string(),
                        optional: false,
                    });
                }
            }
            _ => {}
        }
    }
    params
}

pub(super) fn format_prop_key(key: &str) -> String {
    let is_valid_ident = !key.is_empty()
        && key
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    if is_valid_ident {
        key.to_string()
    } else {
        format!("{key:?}")
    }
}

fn format_param_ts_type(params: &[ParamSpec]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let fields: Vec<String> = params
        .iter()
        .map(|p| {
            let key = format_prop_key(&p.name);
            if p.optional {
                format!("{key}?: {}", p.ts_type)
            } else {
                format!("{key}: {}", p.ts_type)
            }
        })
        .collect();
    format!("{{ {} }}", fields.join("; "))
}

fn has_required_param(params: &[ParamSpec]) -> bool {
    params.iter().any(|p| !p.optional)
}

fn has_request_body(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS")
}

fn emit_node_ts_type(node: &RouteTreeNode, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    for ep in node.endpoints.values() {
        let req_param = has_required_param(&ep.params);
        let req_query = ep
            .inputs
            .query
            .as_ref()
            .is_some_and(|q| q.has_required_input);
        let req_json = has_request_body(&ep.method)
            && ep
                .inputs
                .json
                .as_ref()
                .is_some_and(|j| j.has_required_input);
        let req_form = has_request_body(&ep.method)
            && ep
                .inputs
                .form
                .as_ref()
                .is_some_and(|f| f.has_required_input);
        let req_header = ep
            .inputs
            .header
            .as_ref()
            .is_some_and(|h| h.has_required_input);

        let mut arg_fields = Vec::new();
        if !ep.params.is_empty() {
            let opt_mark = if req_param { "" } else { "?" };
            arg_fields.push(format!(
                "param{opt_mark}: {}",
                format_param_ts_type(&ep.params)
            ));
        }

        if let Some(q_spec) = &ep.inputs.query {
            let opt_mark = if req_query { "" } else { "?" };
            arg_fields.push(format!("query{opt_mark}: {}", q_spec.input_ts));
        } else {
            arg_fields.push("query?: PyrisQuery".to_string());
        }

        if has_request_body(&ep.method) {
            if let Some(j_spec) = &ep.inputs.json {
                let opt_mark = if req_json { "" } else { "?" };
                arg_fields.push(format!("json{opt_mark}: {}", j_spec.input_ts));
            } else {
                arg_fields.push("json?: unknown".to_string());
            }
            if let Some(f_spec) = &ep.inputs.form {
                let opt_mark = if req_form { "" } else { "?" };
                arg_fields.push(format!("form{opt_mark}: {}", f_spec.input_ts));
            }
        }

        if let Some(h_spec) = &ep.inputs.header {
            let opt_mark = if req_header { "" } else { "?" };
            arg_fields.push(format!(
                "headers{opt_mark}: {} & Record<string, string>",
                h_spec.input_ts
            ));
        } else {
            arg_fields.push("headers?: Record<string, string>".to_string());
        }
        arg_fields.push("init?: RequestInit".to_string());

        let any_required = req_param || req_query || req_json || req_form || req_header;
        let args_opt = if any_required { "" } else { "?" };
        out.push_str(&format!(
            "{pad}{}(args{args_opt}: {{ {} }}): Promise<PyrisResponse<{}>>;\n",
            format_prop_key(&ep.method_key),
            arg_fields.join("; "),
            ep.response_ts_type
        ));
    }

    if let Some(any_ep) = node.endpoints.values().next() {
        let req_param = has_required_param(&any_ep.params);
        let req_query = any_ep
            .inputs
            .query
            .as_ref()
            .is_some_and(|q| q.has_required_input);
        let mut url_fields = Vec::new();
        if !any_ep.params.is_empty() {
            let opt_mark = if req_param { "" } else { "?" };
            url_fields.push(format!(
                "param{opt_mark}: {}",
                format_param_ts_type(&any_ep.params)
            ));
        }
        if let Some(q_spec) = &any_ep.inputs.query {
            let opt_mark = if req_query { "" } else { "?" };
            url_fields.push(format!("query{opt_mark}: {}", q_spec.input_ts));
        } else {
            url_fields.push("query?: PyrisQuery".to_string());
        }
        let args_opt = if req_param || req_query { "" } else { "?" };
        out.push_str(&format!(
            "{pad}$url(args{args_opt}: {{ {} }}): URL;\n",
            url_fields.join("; ")
        ));
    }

    for (seg, child) in &node.children {
        out.push_str(&format!("{pad}{}: {{\n", format_prop_key(seg)));
        emit_node_ts_type(child, indent + 1, out);
        out.push_str(&format!("{pad}}};\n"));
    }
}

fn emit_node_runtime(node: &RouteTreeNode, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    for ep in node.endpoints.values() {
        out.push_str(&format!(
            "{pad}{}: (args?: any) => __req<{}>({:?}, {:?}, args),\n",
            format_prop_key(&ep.method_key),
            ep.response_ts_type,
            ep.method,
            ep.raw_path
        ));
    }

    if let Some(any_ep) = node.endpoints.values().next() {
        out.push_str(&format!(
            "{pad}$url: (args?: any) => new URL(__buildUrl(baseUrl, {:?}, args?.param, args?.query)),\n",
            any_ep.raw_path
        ));
    }

    for (seg, child) in &node.children {
        out.push_str(&format!("{pad}{}: {{\n", format_prop_key(seg)));
        emit_node_runtime(child, indent + 1, out);
        out.push_str(&format!("{pad}}},\n"));
    }
}

