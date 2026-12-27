//! Ahead-of-time lightweight typed RPC client generator (`pyris client`).
//!
//! Generates a zero-dependency, statically typed TypeScript client directly from
//! Pyris's analyzed `AppIR` — inferring both request input schemas (`zValidator`
//! and `hono/validator` across `json`, `query`, `param`, `header`, and `form`)
//! and response JSON return shapes (including `c.req.valid(...)`, local `const`
//! bindings, destructuring, and object spreads) without relying on heavy
//! recursive TypeScript type inference (`hc<AppType>()`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, ArrowFunctionBody, BinaryOperator, BindingPattern,
    CallExpression, Expression, LogicalOperator, ObjectPropertyKind, PropertyKey, Statement,
    UnaryOperator,
};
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
struct ValidatedTargetType {
    input_ts: String,
    output_ts: String,
    output_fields: Option<BTreeMap<String, (String, bool)>>,
    has_required_input: bool,
}

#[derive(Debug, Clone, Default)]
struct RouteInputSpecs {
    json: Option<ValidatedTargetType>,
    query: Option<ValidatedTargetType>,
    param: Option<ValidatedTargetType>,
    header: Option<ValidatedTargetType>,
    form: Option<ValidatedTargetType>,
    body: Option<ValidatedTargetType>,
    response: Option<ValidatedTargetType>,
}

impl RouteInputSpecs {
    fn get_target(&self, target: &str) -> Option<&ValidatedTargetType> {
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
struct ValidatorBindings {
    zod_validators: HashSet<String>,
    hono_validators: HashSet<String>,
    zod_namespaces: HashSet<String>,
    /// Top-level `const SchemaName = <expr source>` definitions from `passthrough_stmts` & `module_scopes`.
    schema_defs: HashMap<String, String>,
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
    fn input_fields_lookup(&self, field: &str) -> Option<String> {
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

fn lower_schema_source(schema_src: &str, bindings: &ValidatorBindings) -> Option<ValidatedTargetType> {
    let wrapped = format!("({schema_src});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(es) = &parsed.program.body[0] else {
        return None;
    };
    let mut visited = HashSet::new();
    let zod_ty = lower_zod_expr(unwrap_parens(&es.expression), bindings, &mut visited)?;
    Some(ValidatedTargetType {
        input_ts: zod_ty.input_ts,
        output_ts: zod_ty.output_ts,
        output_fields: zod_ty.output_fields,
        has_required_input: zod_ty.has_required_input,
    })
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

#[derive(Debug, Clone)]
struct LoweredZod {
    input_ts: String,
    output_ts: String,
    in_optional: bool,
    out_optional: bool,
    has_required_input: bool,
    input_fields: Option<BTreeMap<String, (String, bool)>>,
    output_fields: Option<BTreeMap<String, (String, bool)>>,
}

impl LoweredZod {
    fn simple(in_ts: impl Into<String>, out_ts: impl Into<String>) -> Self {
        Self {
            input_ts: in_ts.into(),
            output_ts: out_ts.into(),
            in_optional: false,
            out_optional: false,
            has_required_input: true,
            input_fields: None,
            output_fields: None,
        }
    }
}

fn append_null_union(ts: &str) -> String {
    if ts == "unknown" || ts == "any" || ts.ends_with("| null") {
        ts.to_string()
    } else {
        format!("{ts} | null")
    }
}

fn format_array_ts(elem: &str) -> String {
    if elem.contains(" | ") || elem.contains(" & ") {
        format!("({elem})[]")
    } else {
        format!("{elem}[]")
    }
}

fn format_object_fields_ts(fields: &BTreeMap<String, (String, bool)>) -> String {
    if fields.is_empty() {
        return "Record<string, never>".to_string();
    }
    let parts: Vec<String> = fields
        .iter()
        .map(|(k, (ty, opt))| {
            let key = format_prop_key(k);
            if *opt {
                format!("{key}?: {ty}")
            } else {
                format!("{key}: {ty}")
            }
        })
        .collect();
    format!("{{ {} }}", parts.join("; "))
}

fn lower_zod_expr(
    expr: &Expression<'_>,
    bindings: &ValidatorBindings,
    visited: &mut HashSet<String>,
) -> Option<LoweredZod> {
    let expr = unwrap_parens(expr);
    if let Expression::Identifier(id) = expr {
        let name = id.name.as_str();
        if visited.contains(name) {
            return None;
        }
        let def_src = bindings.schema_defs.get(name)?;
        visited.insert(name.to_string());
        let wrapped = format!("({def_src});");
        let alloc = Allocator::default();
        let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
        let res = if parsed.diagnostics.is_empty() && parsed.program.body.len() == 1 {
            if let Statement::ExpressionStatement(es) = &parsed.program.body[0] {
                lower_zod_expr(&es.expression, bindings, visited)
            } else {
                None
            }
        } else {
            None
        };
        visited.remove(name);
        return res;
    }

    let Expression::CallExpression(call) = expr else {
        return None;
    };
    let Expression::StaticMemberExpression(mem) = unwrap_parens(&call.callee) else {
        return None;
    };
    let method = mem.property.name.as_str();
    let recv = unwrap_parens(&mem.object);

    // 1. `z.coerce.<prim>()`
    if let Expression::StaticMemberExpression(inner_mem) = recv {
        if let Expression::Identifier(z_id) = unwrap_parens(&inner_mem.object) {
            if bindings.zod_namespaces.contains(z_id.name.as_str())
                && inner_mem.property.name == "coerce"
            {
                return match method {
                    "number" | "int" | "float32" | "float64" => {
                        Some(LoweredZod::simple("number | string", "number"))
                    }
                    "boolean" => Some(LoweredZod::simple("boolean | string | number", "boolean")),
                    "string" => Some(LoweredZod::simple("string | number | boolean", "string")),
                    "bigint" => Some(LoweredZod::simple("bigint | number | string", "bigint")),
                    _ => None,
                };
            }
            if bindings.zod_namespaces.contains(z_id.name.as_str())
                && inner_mem.property.name == "iso"
            {
                return Some(LoweredZod::simple("string", "string"));
            }
        }
    }

    // 2. Root `z.<builder>(...)` calls
    if let Expression::Identifier(z_id) = recv {
        if bindings.zod_namespaces.contains(z_id.name.as_str()) {
            return match method {
                "string" | "email" | "url" | "uuid" | "guid" | "cuid" | "cuid2" | "ulid"
                | "nanoid" | "ipv4" | "ipv6" | "cidrv4" | "cidrv6" | "base64" | "base64url"
                | "jwt" | "emoji" | "e164" => Some(LoweredZod::simple("string", "string")),
                "number" | "int" | "int32" | "uint32" | "float32" | "float64" => {
                    Some(LoweredZod::simple("number", "number"))
                }
                "boolean" => Some(LoweredZod::simple("boolean", "boolean")),
                "bigint" => Some(LoweredZod::simple("bigint", "bigint")),
                "null" => Some(LoweredZod::simple("null", "null")),
                "undefined" => {
                    let mut z = LoweredZod::simple("undefined", "undefined");
                    z.in_optional = true;
                    z.out_optional = true;
                    z.has_required_input = false;
                    Some(z)
                }
                "any" => {
                    let mut z = LoweredZod::simple("any", "any");
                    z.in_optional = true;
                    z.has_required_input = false;
                    Some(z)
                }
                "unknown" => {
                    let mut z = LoweredZod::simple("unknown", "unknown");
                    z.in_optional = true;
                    z.has_required_input = false;
                    Some(z)
                }
                "literal" => {
                    let arg = call.arguments.first()?.as_expression()?;
                    let lit = lower_zod_literal_arg(arg)?;
                    Some(LoweredZod::simple(lit.clone(), lit))
                }
                "enum" => {
                    let arg = call.arguments.first()?.as_expression()?;
                    let Expression::ArrayExpression(arr) = unwrap_parens(arg) else {
                        return None;
                    };
                    let mut vals = Vec::new();
                    for el in &arr.elements {
                        let ArrayExpressionElement::StringLiteral(s) = el else {
                            return None;
                        };
                        vals.push(format!("{:?}", s.value.as_str()?));
                    }
                    if vals.is_empty() {
                        return None;
                    }
                    let joined = vals.join(" | ");
                    Some(LoweredZod::simple(joined.clone(), joined))
                }
                "array" => {
                    let arg = call.arguments.first()?.as_expression()?;
                    let inner = lower_zod_expr(arg, bindings, visited)?;
                    Some(LoweredZod::simple(
                        format_array_ts(&inner.input_ts),
                        format_array_ts(&inner.output_ts),
                    ))
                }
                "record" => {
                    let (k_ty, v_ty) = if call.arguments.len() >= 2 {
                        let k = lower_zod_expr(
                            call.arguments[0].as_expression()?,
                            bindings,
                            visited,
                        )?;
                        let v = lower_zod_expr(
                            call.arguments[1].as_expression()?,
                            bindings,
                            visited,
                        )?;
                        (k, v)
                    } else if call.arguments.len() == 1 {
                        let v = lower_zod_expr(
                            call.arguments[0].as_expression()?,
                            bindings,
                            visited,
                        )?;
                        (LoweredZod::simple("string", "string"), v)
                    } else {
                        return None;
                    };
                    Some(LoweredZod::simple(
                        format!("Record<{}, {}>", k_ty.input_ts, v_ty.input_ts),
                        format!("Record<{}, {}>", k_ty.output_ts, v_ty.output_ts),
                    ))
                }
                "tuple" => {
                    let arg = call.arguments.first()?.as_expression()?;
                    let Expression::ArrayExpression(arr) = unwrap_parens(arg) else {
                        return None;
                    };
                    let mut ins = Vec::with_capacity(arr.elements.len());
                    let mut outs = Vec::with_capacity(arr.elements.len());
                    for el in &arr.elements {
                        let e = el.as_expression()?;
                        let item = lower_zod_expr(e, bindings, visited)?;
                        ins.push(item.input_ts);
                        outs.push(item.output_ts);
                    }
                    Some(LoweredZod::simple(
                        format!("[{}]", ins.join(", ")),
                        format!("[{}]", outs.join(", ")),
                    ))
                }
                "union" | "discriminatedUnion" => {
                    let arr_arg = if method == "discriminatedUnion" {
                        call.arguments.get(1)?.as_expression()?
                    } else {
                        call.arguments.first()?.as_expression()?
                    };
                    let Expression::ArrayExpression(arr) = unwrap_parens(arr_arg) else {
                        return None;
                    };
                    let mut ins = Vec::new();
                    let mut outs = Vec::new();
                    let mut all_req = true;
                    for el in &arr.elements {
                        let item = lower_zod_expr(el.as_expression()?, bindings, visited)?;
                        all_req &= item.has_required_input && !item.in_optional;
                        ins.push(item.input_ts);
                        outs.push(item.output_ts);
                    }
                    if ins.is_empty() {
                        return None;
                    }
                    let mut res = LoweredZod::simple(ins.join(" | "), outs.join(" | "));
                    res.has_required_input = all_req;
                    Some(res)
                }
                "intersection" => {
                    if call.arguments.len() < 2 {
                        return None;
                    }
                    let a = lower_zod_expr(call.arguments[0].as_expression()?, bindings, visited)?;
                    let b = lower_zod_expr(call.arguments[1].as_expression()?, bindings, visited)?;
                    let mut res = LoweredZod::simple(
                        format!("{} & {}", a.input_ts, b.input_ts),
                        format!("{} & {}", a.output_ts, b.output_ts),
                    );
                    res.has_required_input = a.has_required_input || b.has_required_input;
                    Some(res)
                }
                "object" | "strictObject" | "looseObject" => {
                    let mut in_fields = BTreeMap::new();
                    let mut out_fields = BTreeMap::new();
                    if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression) {
                        let Expression::ObjectExpression(obj) = unwrap_parens(arg0) else {
                            return None;
                        };
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                return None;
                            };
                            let key = extract_static_prop_name(&p.key)?;
                            let field_z = lower_zod_expr(&p.value, bindings, visited)?;
                            in_fields.insert(
                                key.clone(),
                                (field_z.input_ts, field_z.in_optional),
                            );
                            out_fields
                                .insert(key, (field_z.output_ts, field_z.out_optional));
                        }
                    }
                    let has_req = in_fields.values().any(|(_, opt)| !*opt);
                    let in_ts = format_object_fields_ts(&in_fields);
                    let out_ts = format_object_fields_ts(&out_fields);
                    Some(LoweredZod {
                        input_ts: in_ts,
                        output_ts: out_ts,
                        in_optional: false,
                        out_optional: false,
                        has_required_input: has_req,
                        input_fields: Some(in_fields),
                        output_fields: Some(out_fields),
                    })
                }
                _ => None,
            };
        }
    }

    // 3. Chained schema methods (`schema.optional()`, `schema.default(...)`, `schema.min(...)`, etc.)
    let mut base = lower_zod_expr(recv, bindings, visited)?;
    match method {
        "optional" | "exactOptional" => {
            base.in_optional = true;
            base.out_optional = true;
            base.has_required_input = false;
            Some(base)
        }
        "default" | "prefault" | "catch" => {
            base.in_optional = true;
            base.out_optional = false;
            base.has_required_input = false;
            Some(base)
        }
        "nullable" => {
            base.input_ts = append_null_union(&base.input_ts);
            base.output_ts = append_null_union(&base.output_ts);
            base.input_fields = None;
            base.output_fields = None;
            Some(base)
        }
        "nullish" => {
            base.in_optional = true;
            base.out_optional = true;
            base.has_required_input = false;
            base.input_ts = append_null_union(&base.input_ts);
            base.output_ts = append_null_union(&base.output_ts);
            base.input_fields = None;
            base.output_fields = None;
            Some(base)
        }
        "array" => Some(LoweredZod::simple(
            format_array_ts(&base.input_ts),
            format_array_ts(&base.output_ts),
        )),
        "or" => {
            let rhs = lower_zod_expr(call.arguments.first()?.as_expression()?, bindings, visited)?;
            let mut res = LoweredZod::simple(
                format!("{} | {}", base.input_ts, rhs.input_ts),
                format!("{} | {}", base.output_ts, rhs.output_ts),
            );
            res.has_required_input =
                (base.has_required_input && !base.in_optional) && (rhs.has_required_input && !rhs.in_optional);
            Some(res)
        }
        "and" => {
            let rhs = lower_zod_expr(call.arguments.first()?.as_expression()?, bindings, visited)?;
            let mut res = LoweredZod::simple(
                format!("{} & {}", base.input_ts, rhs.input_ts),
                format!("{} & {}", base.output_ts, rhs.output_ts),
            );
            res.has_required_input = base.has_required_input || rhs.has_required_input;
            Some(res)
        }
        "partial" => {
            if let (Some(mut inf), Some(mut outf)) =
                (base.input_fields.take(), base.output_fields.take())
            {
                for (_, opt) in inf.values_mut() {
                    *opt = true;
                }
                for (_, opt) in outf.values_mut() {
                    *opt = true;
                }
                base.input_ts = format_object_fields_ts(&inf);
                base.output_ts = format_object_fields_ts(&outf);
                base.has_required_input = false;
                base.input_fields = Some(inf);
                base.output_fields = Some(outf);
            }
            Some(base)
        }
        "required" => {
            if let (Some(mut inf), Some(mut outf)) =
                (base.input_fields.take(), base.output_fields.take())
            {
                for (_, opt) in inf.values_mut() {
                    *opt = false;
                }
                for (_, opt) in outf.values_mut() {
                    *opt = false;
                }
                base.has_required_input = !inf.is_empty();
                base.input_ts = format_object_fields_ts(&inf);
                base.output_ts = format_object_fields_ts(&outf);
                base.input_fields = Some(inf);
                base.output_fields = Some(outf);
            }
            Some(base)
        }
        "extend" => {
            if let (Some(mut inf), Some(mut outf), Some(arg0)) = (
                base.input_fields.clone(),
                base.output_fields.clone(),
                call.arguments.first().and_then(Argument::as_expression),
            ) {
                if let Expression::ObjectExpression(obj) = unwrap_parens(arg0) {
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = extract_static_prop_name(&p.key)?;
                        let fz = lower_zod_expr(&p.value, bindings, visited)?;
                        inf.insert(key.clone(), (fz.input_ts, fz.in_optional));
                        outf.insert(key, (fz.output_ts, fz.out_optional));
                    }
                    base.has_required_input = inf.values().any(|(_, opt)| !*opt);
                    base.input_ts = format_object_fields_ts(&inf);
                    base.output_ts = format_object_fields_ts(&outf);
                    base.input_fields = Some(inf);
                    base.output_fields = Some(outf);
                }
            }
            Some(base)
        }
        "merge" => {
            if let (Some(mut inf), Some(mut outf), Some(arg0)) = (
                base.input_fields.clone(),
                base.output_fields.clone(),
                call.arguments.first().and_then(Argument::as_expression),
            ) {
                let other = lower_zod_expr(arg0, bindings, visited)?;
                if let (Some(oin), Some(oout)) = (other.input_fields, other.output_fields) {
                    inf.extend(oin);
                    outf.extend(oout);
                    base.has_required_input = inf.values().any(|(_, opt)| !*opt);
                    base.input_ts = format_object_fields_ts(&inf);
                    base.output_ts = format_object_fields_ts(&outf);
                    base.input_fields = Some(inf);
                    base.output_fields = Some(outf);
                }
            }
            Some(base)
        }
        "pick" | "omit" => {
            if let (Some(mut inf), Some(mut outf), Some(arg0)) = (
                base.input_fields.clone(),
                base.output_fields.clone(),
                call.arguments.first().and_then(Argument::as_expression),
            ) {
                if let Expression::ObjectExpression(mask_obj) = unwrap_parens(arg0) {
                    let mut keys = HashSet::new();
                    for prop in &mask_obj.properties {
                        if let ObjectPropertyKind::ObjectProperty(p) = prop {
                            if let Some(k) = extract_static_prop_name(&p.key) {
                                if !matches!(&p.value, Expression::BooleanLiteral(b) if !b.value) {
                                    keys.insert(k);
                                }
                            }
                        }
                    }
                    if method == "pick" {
                        inf.retain(|k, _| keys.contains(k));
                        outf.retain(|k, _| keys.contains(k));
                    } else {
                        inf.retain(|k, _| !keys.contains(k));
                        outf.retain(|k, _| !keys.contains(k));
                    }
                    base.has_required_input = inf.values().any(|(_, opt)| !*opt);
                    base.input_ts = format_object_fields_ts(&inf);
                    base.output_ts = format_object_fields_ts(&outf);
                    base.input_fields = Some(inf);
                    base.output_fields = Some(outf);
                }
            }
            Some(base)
        }
        "transform" | "pipe" => {
            // Input type remains `base`, while output comes from transform/target if inferable
            if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression) {
                if method == "pipe" {
                    if let Some(piped) = lower_zod_expr(arg0, bindings, visited) {
                        base.output_ts = piped.output_ts;
                        base.output_fields = piped.output_fields;
                        return Some(base);
                    }
                } else if let Some((out_ts, out_fields)) = infer_fn_output_type(arg0) {
                    base.output_ts = out_ts;
                    base.output_fields = out_fields;
                    return Some(base);
                }
            }
            base.output_ts = "unknown".to_string();
            base.output_fields = None;
            Some(base)
        }
        // Refinement & metadata modifiers preserve both input and output types
        "min" | "max" | "length" | "nonempty" | "email" | "url" | "uuid" | "guid" | "cuid"
        | "cuid2" | "ulid" | "nanoid" | "regex" | "includes" | "startsWith" | "endsWith"
        | "trim" | "toLowerCase" | "toUpperCase" | "normalize" | "int" | "positive"
        | "nonnegative" | "negative" | "nonpositive" | "multipleOf" | "step" | "gt" | "gte"
        | "lt" | "lte" | "finite" | "safe" | "strict" | "passthrough" | "strip" | "readonly"
        | "refine" | "superRefine" | "check" | "describe" | "meta" | "brand" => Some(base),
        _ => Some(base),
    }
}

fn lower_zod_literal_arg(expr: &Expression<'_>) -> Option<String> {
    match unwrap_parens(expr) {
        Expression::StringLiteral(s) => Some(format!("{:?}", s.value.as_str()?)),
        Expression::NumericLiteral(n) => Some(n.raw.as_ref().map(|r| r.as_str().to_string()).unwrap_or_else(|| n.value.to_string())),
        Expression::BooleanLiteral(b) => Some(b.value.to_string()),
        Expression::NullLiteral(_) => Some("null".to_string()),
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
            if let Expression::NumericLiteral(n) = unwrap_parens(&u.argument) {
                Some(format!("-{}", n.value))
            } else {
                None
            }
        }
        Expression::ArrayExpression(arr) => {
            let mut parts = Vec::new();
            for el in &arr.elements {
                parts.push(lower_zod_literal_arg(el.as_expression()?)?);
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" | "))
            }
        }
        _ => None,
    }
}

fn infer_inline_validator_source(target: &str, src: &str) -> Option<ValidatedTargetType> {
    let wrapped = format!("({src});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::ts()).parse();
    if !parsed.diagnostics.is_empty() {
        return None;
    }
    let Statement::ExpressionStatement(es) = parsed.program.body.first()? else {
        return None;
    };
    infer_hono_validator_fn(target, &es.expression)
}

fn infer_response_transformer_type(resp_fn_src: &str, inner_ty: &str) -> Option<String> {
    let wrapped = format!("({resp_fn_src});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::ts()).parse();
    if !parsed.diagnostics.is_empty() {
        return None;
    }
    let Statement::ExpressionStatement(es) = parsed.program.body.first()? else {
        return None;
    };
    let expr = unwrap_parens(&es.expression);
    let (params, expr_body, stmts_body) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(eb) = arrow.body.as_expression() {
                (&arrow.params, Some(eb), None)
            } else if let ArrowFunctionBody::FunctionBody(fb) = &arrow.body {
                (&arrow.params, None, Some(fb.statements.as_slice()))
            } else {
                return None;
            }
        }
        Expression::FunctionExpression(func) => {
            let fb = func.body.as_ref()?;
            (&func.params, None, Some(fb.statements.as_slice()))
        }
        _ => return None,
    };
    let mut env = LocalTypeEnv::default();
    if let Some(p0) = params.items.first() {
        if let BindingPattern::BindingIdentifier(id) = &p0.pattern {
            env.vars.insert(id.name.as_str().to_string(), inner_ty.to_string());
        }
    }
    if let Some(eb) = expr_body {
        return Some(infer_js_expr_ts_type(eb, &env));
    }
    if let Some(stmts) = stmts_body {
        let mut out = BTreeSet::new();
        for stmt in stmts {
            match stmt {
                Statement::VariableDeclaration(vd) => record_var_decl_types(vd, &mut env),
                Statement::ReturnStatement(ret) => {
                    if let Some(arg) = &ret.argument {
                        out.insert(infer_js_expr_ts_type(arg, &env));
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            return Some(out.into_iter().collect::<Vec<_>>().join(" | "));
        }
    }
    None
}

fn infer_hono_validator_fn(target: &str, fn_expr: &Expression<'_>) -> Option<ValidatedTargetType> {
    let fn_expr = unwrap_parens(fn_expr);
    let (params, expr_body, stmts_body) = match fn_expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(eb) = arrow.body.as_expression() {
                (&arrow.params, Some(eb), None)
            } else if let ArrowFunctionBody::FunctionBody(fb) = &arrow.body {
                (&arrow.params, None, Some(fb.statements.as_slice()))
            } else {
                return None;
            }
        }
        Expression::FunctionExpression(func) => {
            let fb = func.body.as_ref()?;
            (&func.params, None, Some(fb.statements.as_slice()))
        }
        _ => return None,
    };

    let val_param = params.items.first().and_then(|p| match &p.pattern {
        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
        _ => None,
    });
    let c_param = params.items.get(1).and_then(|p| match &p.pattern {
        BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
        _ => None,
    });

    let (output_ts, output_fields) = infer_validator_return_shape(expr_body, stmts_body, c_param);

    // Infer input keys accessed on `value` (e.g. `value.q`, `value["page"]`, or `const { title } = value`)
    let mut accessed_keys: BTreeMap<String, bool> = BTreeMap::new();
    if let Some(vp) = val_param {
        if let Some(p0) = params.items.first() {
            let _ = p0;
        }
        if let Some(eb) = expr_body {
            collect_accessed_keys_in_expr(eb, vp, &mut accessed_keys);
        }
        if let Some(stmts) = stmts_body {
            collect_accessed_keys_in_stmts(stmts, vp, &mut accessed_keys);
        }
    } else if let Some(p0) = params.items.first() {
        if let BindingPattern::ObjectPattern(obj_pat) = &p0.pattern {
            for prop in &obj_pat.properties {
                if let Some(k) = extract_static_prop_name(&prop.key) {
                    let has_default = matches!(prop.value, BindingPattern::AssignmentPattern(_));
                    accessed_keys.insert(k, has_default);
                }
            }
        }
    }

    let default_val_ty = match target {
        "query" => "string | number | boolean",
        "param" | "header" => "string",
        _ => "unknown",
    };

    let (input_ts, has_req) = if !accessed_keys.is_empty() {
        let mut in_fields = BTreeMap::new();
        for (k, has_default) in &accessed_keys {
            let field_ty = if target == "json" {
                output_fields
                    .as_ref()
                    .and_then(|of| of.get(k))
                    .map(|(ty, _)| ty.clone())
                    .unwrap_or_else(|| default_val_ty.to_string())
            } else {
                default_val_ty.to_string()
            };
            let out_opt = output_fields
                .as_ref()
                .and_then(|of| of.get(k))
                .map(|(_, opt)| *opt)
                .unwrap_or(false);
            in_fields.insert(k.clone(), (field_ty, *has_default || out_opt));
        }
        let req = in_fields.values().any(|(_, opt)| !*opt);
        (format_object_fields_ts(&in_fields), req)
    } else if let Some(of) = &output_fields {
        let mut in_fields = BTreeMap::new();
        for (k, (ty, opt)) in of {
            let fty = if target == "query" {
                "string | number | boolean".to_string()
            } else if target == "param" || target == "header" {
                "string".to_string()
            } else {
                ty.clone()
            };
            in_fields.insert(k.clone(), (fty, *opt));
        }
        let req = in_fields.values().any(|(_, opt)| !*opt);
        (format_object_fields_ts(&in_fields), req)
    } else {
        let fallback_in = match target {
            "query" => "PyrisQuery",
            "header" => "Record<string, string>",
            _ => "unknown",
        };
        (fallback_in.to_string(), false)
    };

    Some(ValidatedTargetType {
        input_ts,
        output_ts,
        output_fields,
        has_required_input: has_req,
    })
}

fn infer_fn_output_type(
    fn_expr: &Expression<'_>,
) -> Option<(String, Option<BTreeMap<String, (String, bool)>>)> {
    match unwrap_parens(fn_expr) {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(eb) = arrow.body.as_expression() {
                Some(infer_validator_return_shape(Some(eb), None, None))
            } else if let ArrowFunctionBody::FunctionBody(fb) = &arrow.body {
                Some(infer_validator_return_shape(
                    None,
                    Some(fb.statements.as_slice()),
                    None,
                ))
            } else {
                None
            }
        }
        Expression::FunctionExpression(func) => {
            let fb = func.body.as_ref()?;
            Some(infer_validator_return_shape(
                None,
                Some(fb.statements.as_slice()),
                None,
            ))
        }
        _ => None,
    }
}

fn infer_validator_return_shape(
    expr_body: Option<&Expression<'_>>,
    stmts_body: Option<&[Statement<'_>]>,
    c_param: Option<&str>,
) -> (String, Option<BTreeMap<String, (String, bool)>>) {
    let env = LocalTypeEnv::default();
    if let Some(eb) = expr_body {
        if is_error_response_expr(eb, c_param) {
            return ("unknown".to_string(), None);
        }
        return infer_expr_type_with_fields(eb, &env);
    }
    let Some(stmts) = stmts_body else {
        return ("unknown".to_string(), None);
    };
    let mut env = env;
    let mut types = BTreeSet::new();
    let mut last_fields: Option<BTreeMap<String, (String, bool)>> = None;
    let mut return_count = 0usize;
    collect_validator_returns(
        stmts,
        c_param,
        &mut env,
        &mut types,
        &mut last_fields,
        &mut return_count,
    );
    if types.is_empty() {
        ("unknown".to_string(), None)
    } else {
        let fields = if return_count == 1 { last_fields } else { None };
        (types.into_iter().collect::<Vec<_>>().join(" | "), fields)
    }
}

fn is_error_response_expr(expr: &Expression<'_>, c_param: Option<&str>) -> bool {
    match unwrap_parens(expr) {
        Expression::NewExpression(ne) => {
            matches!(&ne.callee, Expression::Identifier(id) if id.name == "Response")
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(m) = &call.callee {
                if let (Some(cp), Expression::Identifier(obj)) = (c_param, &m.object) {
                    if obj.name.as_str() == cp
                        && matches!(
                            m.property.name.as_str(),
                            "json" | "text" | "html" | "body" | "newResponse" | "redirect" | "notFound"
                        )
                    {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn collect_validator_returns(
    stmts: &[Statement<'_>],
    c_param: Option<&str>,
    env: &mut LocalTypeEnv,
    types: &mut BTreeSet<String>,
    last_fields: &mut Option<BTreeMap<String, (String, bool)>>,
    return_count: &mut usize,
) {
    for st in stmts {
        match st {
            Statement::VariableDeclaration(vd) => {
                record_var_decl_types(vd, env);
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    if !is_error_response_expr(arg, c_param) {
                        let (ty, fields) = infer_expr_type_with_fields(arg, env);
                        types.insert(ty);
                        *last_fields = fields;
                        *return_count += 1;
                    }
                }
            }
            Statement::IfStatement(ifs) => {
                // Narrow `typeof x !== "string"` / `!x` early-return guards for subsequent statements!
                if ifs.alternate.is_none() && stmt_always_exits(&ifs.consequent) {
                    apply_typeof_guard_narrowing(&ifs.test, env);
                }
                let mut branch_env = env.clone();
                collect_validator_returns(
                    std::slice::from_ref(&ifs.consequent),
                    c_param,
                    &mut branch_env,
                    types,
                    last_fields,
                    return_count,
                );
                if let Some(alt) = &ifs.alternate {
                    let mut alt_env = env.clone();
                    collect_validator_returns(
                        std::slice::from_ref(alt),
                        c_param,
                        &mut alt_env,
                        types,
                        last_fields,
                        return_count,
                    );
                }
            }
            Statement::BlockStatement(blk) => {
                collect_validator_returns(
                    &blk.body,
                    c_param,
                    env,
                    types,
                    last_fields,
                    return_count,
                );
            }
            _ => {}
        }
    }
}

fn stmt_always_exits(st: &Statement<'_>) -> bool {
    match st {
        Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => true,
        Statement::BlockStatement(b) => b.body.iter().any(stmt_always_exits),
        _ => false,
    }
}

fn apply_typeof_guard_narrowing(cond: &Expression<'_>, env: &mut LocalTypeEnv) {
    match unwrap_parens(cond) {
        Expression::LogicalExpression(le) if le.operator == LogicalOperator::Or => {
            apply_typeof_guard_narrowing(&le.left, env);
            apply_typeof_guard_narrowing(&le.right, env);
        }
        Expression::UnaryExpression(ue) if ue.operator == UnaryOperator::LogicalNot => {
            if let Expression::Identifier(id) = unwrap_parens(&ue.argument) {
                let name = id.name.as_str();
                if let Some(existing) = env.vars.get(name).cloned() {
                    let stripped = existing
                        .replace(" | undefined", "")
                        .replace("undefined | ", "");
                    env.vars.insert(name.to_string(), stripped);
                }
            }
        }
        Expression::BinaryExpression(be)
            if matches!(
                be.operator,
                BinaryOperator::StrictInequality | BinaryOperator::Inequality
            ) =>
        {
            if let (Expression::UnaryExpression(ue), Expression::StringLiteral(sl)) =
                (unwrap_parens(&be.left), unwrap_parens(&be.right))
            {
                if ue.operator == UnaryOperator::Typeof {
                    if let (Expression::Identifier(id), Some(prim)) =
                        (unwrap_parens(&ue.argument), sl.value.as_str())
                    {
                        if matches!(prim, "string" | "number" | "boolean") {
                            env.vars.insert(id.name.as_str().to_string(), prim.to_string());
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_accessed_keys_in_stmts(
    stmts: &[Statement<'_>],
    val_name: &str,
    keys: &mut BTreeMap<String, bool>,
) {
    for st in stmts {
        match st {
            Statement::VariableDeclaration(vd) => {
                for d in &vd.declarations {
                    if let Some(init) = &d.init {
                        if matches!(unwrap_parens(init), Expression::Identifier(id) if id.name.as_str() == val_name)
                        {
                            if let BindingPattern::ObjectPattern(obj_pat) = &d.id {
                                for prop in &obj_pat.properties {
                                    if let Some(k) = extract_static_prop_name(&prop.key) {
                                        let has_def = matches!(
                                            prop.value,
                                            BindingPattern::AssignmentPattern(_)
                                        );
                                        keys.entry(k).or_insert(has_def);
                                    }
                                }
                            }
                        }
                        collect_accessed_keys_in_expr(init, val_name, keys);
                    }
                }
            }
            Statement::ExpressionStatement(es) => {
                collect_accessed_keys_in_expr(&es.expression, val_name, keys);
            }
            Statement::ReturnStatement(rs) => {
                if let Some(arg) = &rs.argument {
                    collect_accessed_keys_in_expr(arg, val_name, keys);
                }
            }
            Statement::IfStatement(ifs) => {
                collect_accessed_keys_in_expr(&ifs.test, val_name, keys);
                collect_accessed_keys_in_stmts(std::slice::from_ref(&ifs.consequent), val_name, keys);
                if let Some(alt) = &ifs.alternate {
                    collect_accessed_keys_in_stmts(std::slice::from_ref(alt), val_name, keys);
                }
            }
            Statement::BlockStatement(b) => {
                collect_accessed_keys_in_stmts(&b.body, val_name, keys);
            }
            _ => {}
        }
    }
}

fn collect_accessed_keys_in_expr(
    expr: &Expression<'_>,
    val_name: &str,
    keys: &mut BTreeMap<String, bool>,
) {
    match unwrap_parens(expr) {
        Expression::StaticMemberExpression(m) => {
            if matches!(unwrap_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == val_name)
            {
                keys.entry(m.property.name.as_str().to_string()).or_insert(false);
            } else {
                collect_accessed_keys_in_expr(&m.object, val_name, keys);
            }
        }
        Expression::ComputedMemberExpression(cm) => {
            if matches!(unwrap_parens(&cm.object), Expression::Identifier(id) if id.name.as_str() == val_name)
            {
                if let Expression::StringLiteral(s) = unwrap_parens(&cm.expression) {
                    if let Some(k) = s.value.as_str() {
                        keys.entry(k.to_string()).or_insert(false);
                    }
                }
            } else {
                collect_accessed_keys_in_expr(&cm.object, val_name, keys);
                collect_accessed_keys_in_expr(&cm.expression, val_name, keys);
            }
        }
        Expression::CallExpression(c) => {
            collect_accessed_keys_in_expr(&c.callee, val_name, keys);
            for a in &c.arguments {
                if let Some(e) = a.as_expression() {
                    collect_accessed_keys_in_expr(e, val_name, keys);
                }
            }
        }
        Expression::BinaryExpression(b) => {
            collect_accessed_keys_in_expr(&b.left, val_name, keys);
            collect_accessed_keys_in_expr(&b.right, val_name, keys);
        }
        Expression::LogicalExpression(l) => {
            let is_fallback = matches!(l.operator, LogicalOperator::Coalesce | LogicalOperator::Or);
            if is_fallback {
                let mut sub = BTreeMap::new();
                collect_accessed_keys_in_expr(&l.left, val_name, &mut sub);
                for (k, _) in sub {
                    keys.insert(k, true);
                }
            } else {
                collect_accessed_keys_in_expr(&l.left, val_name, keys);
            }
            collect_accessed_keys_in_expr(&l.right, val_name, keys);
        }
        Expression::ConditionalExpression(ce) => {
            collect_accessed_keys_in_expr(&ce.test, val_name, keys);
            collect_accessed_keys_in_expr(&ce.consequent, val_name, keys);
            collect_accessed_keys_in_expr(&ce.alternate, val_name, keys);
        }
        Expression::UnaryExpression(u) => {
            collect_accessed_keys_in_expr(&u.argument, val_name, keys);
        }
        Expression::ObjectExpression(obj) => {
            for p in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(op) = p {
                    collect_accessed_keys_in_expr(&op.value, val_name, keys);
                }
            }
        }
        Expression::ArrayExpression(arr) => {
            for el in &arr.elements {
                if let Some(e) = el.as_expression() {
                    collect_accessed_keys_in_expr(e, val_name, keys);
                }
            }
        }
        _ => {}
    }
}

fn extract_static_prop_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
            s.value.as_str().map(|v| v.to_string())
        }
        _ => None,
    }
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

fn format_prop_key(key: &str) -> String {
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

#[derive(Clone, Default)]
struct LocalTypeEnv {
    vars: HashMap<String, String>,
    obj_fields: HashMap<String, BTreeMap<String, (String, bool)>>,
    valid_targets: HashMap<String, ValidatedTargetType>,
}

/// Lightweight AOT inference of `c.json(...)` return shapes from the route's final handler,
/// propagating `c.req.valid(...)` schemas, local `const` aliases, destructuring, and spreads.
fn infer_route_json_type(route: &RouteEntry, inputs: &RouteInputSpecs) -> String {
    if let Some(resp_spec) = &inputs.response {
        return resp_spec.output_ts.clone();
    }
    let Some(handler) = route.handlers.last() else {
        return "unknown".to_string();
    };
    let handler_src = if let Some(f2) = &handler.form2 {
        &f2.final_handler_js
    } else {
        &handler.js_code
    };
    let wrapped = format!("const __h = ({handler_src});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return "unknown".to_string();
    }

    let mut env = LocalTypeEnv::default();
    let mut dh_input_fields: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for target in ["json", "query", "param", "header", "form", "body"] {
        if let Some(spec) = inputs.get_target(target) {
            env.valid_targets.insert(target.to_string(), spec.clone());
            dh_input_fields.insert(target.to_string(), (spec.output_ts.clone(), false));
        }
    }
    if !dh_input_fields.is_empty() {
        env.obj_fields
            .insert("__pyris_dh_input".to_string(), dh_input_fields);
    }

    let mut types = BTreeSet::new();
    let mut saw_non_json_return = false;

    for stmt in &parsed.program.body {
        if let Statement::VariableDeclaration(decl) = stmt {
            for declarator in &decl.declarations {
                if let Some(init) = &declarator.init {
                    let expr = unwrap_parens(init);
                    match expr {
                        Expression::ArrowFunctionExpression(arrow) => {
                            if let Some(expr_body) = arrow.body.as_expression() {
                                collect_return_expr_type(
                                    expr_body,
                                    &env,
                                    &mut types,
                                    &mut saw_non_json_return,
                                );
                            } else if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                                collect_stmts_return_types(
                                    &body.statements,
                                    &mut env,
                                    &mut types,
                                    &mut saw_non_json_return,
                                );
                            }
                        }
                        Expression::FunctionExpression(func) => {
                            if let Some(body) = &func.body {
                                collect_stmts_return_types(
                                    &body.statements,
                                    &mut env,
                                    &mut types,
                                    &mut saw_non_json_return,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    let inner_ty = if types.is_empty() || saw_non_json_return {
        "unknown".to_string()
    } else {
        types.into_iter().collect::<Vec<_>>().join(" | ")
    };
    if let Some(f2) = &handler.form2 {
        if let Some(resp_src) = &f2.response {
            if let Some(transformed) = infer_response_transformer_type(resp_src, &inner_ty) {
                return transformed;
            }
        }
    }
    inner_ty
}

fn unwrap_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn record_var_decl_types(vd: &oxc_ast::ast::VariableDeclaration<'_>, env: &mut LocalTypeEnv) {
    for d in &vd.declarations {
        let Some(init) = &d.init else {
            continue;
        };
        let (ty, fields_opt) = infer_expr_type_with_fields(init, env);
        match &d.id {
            BindingPattern::BindingIdentifier(id) => {
                let name = id.name.as_str().to_string();
                env.vars.insert(name.clone(), ty);
                if let Some(f) = fields_opt {
                    env.obj_fields.insert(name, f);
                }
            }
            BindingPattern::ObjectPattern(obj_pat) => {
                let is_dh_input = matches!(
                    unwrap_parens(init),
                    Expression::Identifier(id) if id.name.as_str() == "__pyris_dh_input"
                );
                if let Some(fields) = &fields_opt {
                    for prop in &obj_pat.properties {
                        let Some(k) = extract_static_prop_name(&prop.key) else {
                            continue;
                        };
                        match &prop.value {
                            BindingPattern::BindingIdentifier(bind_id) => {
                                if let Some((fty, opt)) = fields.get(&k) {
                                    let resolved = if *opt {
                                        format!("{fty} | undefined")
                                    } else {
                                        fty.clone()
                                    };
                                    let bname = bind_id.name.as_str().to_string();
                                    env.vars.insert(bname.clone(), resolved);
                                    if is_dh_input {
                                        if let Some(vt) = env.valid_targets.get(&k) {
                                            if let Some(sub_fields) = &vt.output_fields {
                                                env.obj_fields.insert(bname, sub_fields.clone());
                                            }
                                        }
                                    }
                                }
                            }
                            BindingPattern::AssignmentPattern(assign) => {
                                if let BindingPattern::BindingIdentifier(bind_id) = &assign.left {
                                    let base_ty = fields.get(&k).map(|(fty, _)| fty.clone());
                                    let def_ty = infer_js_expr_ts_type(&assign.right, env);
                                    let resolved = match base_ty {
                                        Some(bt) if bt == def_ty || def_ty == "unknown" => bt,
                                        Some(bt) => format!("{bt} | {def_ty}"),
                                        None => def_ty,
                                    };
                                    env.vars.insert(bind_id.name.as_str().to_string(), resolved);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_stmts_return_types(
    stmts: &[Statement<'_>],
    env: &mut LocalTypeEnv,
    types: &mut BTreeSet<String>,
    saw_non_json: &mut bool,
) {
    for stmt in stmts {
        match stmt {
            Statement::VariableDeclaration(vd) => {
                record_var_decl_types(vd, env);
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    collect_return_expr_type(arg, env, types, saw_non_json);
                }
            }
            Statement::BlockStatement(b) => {
                let mut child_env = env.clone();
                collect_stmts_return_types(&b.body, &mut child_env, types, saw_non_json);
            }
            Statement::IfStatement(ifs) => {
                let mut then_env = env.clone();
                collect_stmt_return_types(&ifs.consequent, &mut then_env, types, saw_non_json);
                if let Some(alt) = &ifs.alternate {
                    let mut alt_env = env.clone();
                    collect_stmt_return_types(alt, &mut alt_env, types, saw_non_json);
                }
            }
            Statement::TryStatement(ts) => {
                let mut try_env = env.clone();
                collect_stmts_return_types(&ts.block.body, &mut try_env, types, saw_non_json);
                if let Some(handler) = &ts.handler {
                    let mut catch_env = env.clone();
                    collect_stmts_return_types(
                        &handler.body.body,
                        &mut catch_env,
                        types,
                        saw_non_json,
                    );
                }
            }
            _ => {}
        }
    }
}

fn collect_stmt_return_types(
    stmt: &Statement<'_>,
    env: &mut LocalTypeEnv,
    types: &mut BTreeSet<String>,
    saw_non_json: &mut bool,
) {
    match stmt {
        Statement::ReturnStatement(ret) => {
            if let Some(arg) = &ret.argument {
                collect_return_expr_type(arg, env, types, saw_non_json);
            }
        }
        Statement::BlockStatement(b) => {
            collect_stmts_return_types(&b.body, env, types, saw_non_json);
        }
        Statement::IfStatement(ifs) => {
            let mut then_env = env.clone();
            collect_stmt_return_types(&ifs.consequent, &mut then_env, types, saw_non_json);
            if let Some(alt) = &ifs.alternate {
                let mut alt_env = env.clone();
                collect_stmt_return_types(alt, &mut alt_env, types, saw_non_json);
            }
        }
        _ => {}
    }
}

fn collect_return_expr_type(
    expr: &Expression<'_>,
    env: &LocalTypeEnv,
    types: &mut BTreeSet<String>,
    saw_non_json: &mut bool,
) {
    let expr = unwrap_parens(expr);
    if let Expression::CallExpression(call) = expr {
        if is_ctx_json_call(call) {
            if let Some(first) = call.arguments.first().and_then(Argument::as_expression) {
                types.insert(infer_js_expr_ts_type(first, env));
                return;
            }
        }
        if let Expression::Identifier(id) = unwrap_parens(&call.callee) {
            if id.name == "__pyris_dh_resp" && call.arguments.len() >= 2 {
                if let Some(val_arg) = call.arguments[1].as_expression() {
                    types.insert(infer_js_expr_ts_type(val_arg, env));
                    return;
                }
            }
        }
    }
    *saw_non_json = true;
}

fn is_ctx_json_call(call: &CallExpression<'_>) -> bool {
    match &call.callee {
        Expression::StaticMemberExpression(m) => m.property.name == "json",
        _ => false,
    }
}

fn infer_expr_type_with_fields(
    expr: &Expression<'_>,
    env: &LocalTypeEnv,
) -> (String, Option<BTreeMap<String, (String, bool)>>) {
    let expr = unwrap_parens(expr);
    match expr {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if name == "undefined" {
                return ("undefined".to_string(), None);
            }
            let ty = env
                .vars
                .get(name)
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            let fields = env.obj_fields.get(name).cloned();
            (ty, fields)
        }
        Expression::ObjectExpression(obj) => {
            let mut fields_map = BTreeMap::new();
            let mut ordered_fields: Vec<(String, String, bool)> = Vec::new();
            for prop in &obj.properties {
                match prop {
                    ObjectPropertyKind::ObjectProperty(p) => {
                        let Some(raw_key) = extract_static_prop_name(&p.key) else {
                            return ("Record<string, unknown>".to_string(), None);
                        };
                        let val_ty = infer_js_expr_ts_type(&p.value, env);
                        if let Some(existing) =
                            ordered_fields.iter_mut().find(|(k, _, _)| k == &raw_key)
                        {
                            existing.1 = val_ty.clone();
                            existing.2 = false;
                        } else {
                            ordered_fields.push((raw_key.clone(), val_ty.clone(), false));
                        }
                        fields_map.insert(raw_key, (val_ty, false));
                    }
                    ObjectPropertyKind::SpreadProperty(sp) => {
                        let (_, spread_fields) = infer_expr_type_with_fields(&sp.argument, env);
                        let Some(sf) = spread_fields else {
                            return ("Record<string, unknown>".to_string(), None);
                        };
                        for (k, (vty, opt)) in sf {
                            if let Some(existing) =
                                ordered_fields.iter_mut().find(|(ek, _, _)| ek == &k)
                            {
                                existing.1 = vty.clone();
                                existing.2 = opt;
                            } else {
                                ordered_fields.push((k.clone(), vty.clone(), opt));
                            }
                            fields_map.insert(k, (vty, opt));
                        }
                    }
                    ObjectPropertyKind::MethodProperty(_) => {
                        return ("Record<string, unknown>".to_string(), None);
                    }
                }
            }
            if ordered_fields.is_empty() {
                ("Record<string, never>".to_string(), Some(fields_map))
            } else {
                let parts: Vec<String> = ordered_fields
                    .iter()
                    .map(|(k, ty, opt)| {
                        let fk = format_prop_key(k);
                        if *opt {
                            format!("{fk}?: {ty}")
                        } else {
                            format!("{fk}: {ty}")
                        }
                    })
                    .collect();
                (format!("{{ {} }}", parts.join("; ")), Some(fields_map))
            }
        }
        Expression::StaticMemberExpression(m) => {
            if let Expression::Identifier(id) = unwrap_parens(&m.object) {
                if id.name.as_str() == "__pyris_dh_input" {
                    if let Some(vt) = env.valid_targets.get(m.property.name.as_str()) {
                        return (vt.output_ts.clone(), vt.output_fields.clone());
                    }
                }
            }
            (infer_js_expr_ts_type(expr, env), None)
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(m) = &call.callee {
                if m.property.name == "valid" && call.arguments.len() == 1 {
                    if let Some(Expression::StringLiteral(s)) =
                        call.arguments[0].as_expression().map(unwrap_parens)
                    {
                        if let Some(target) = s.value.as_str() {
                            if let Some(vt) = env.valid_targets.get(target) {
                                return (vt.output_ts.clone(), vt.output_fields.clone());
                            }
                        }
                    }
                }
            }
            (infer_js_expr_ts_type(expr, env), None)
        }
        _ => (infer_js_expr_ts_type(expr, env), None),
    }
}

fn infer_js_expr_ts_type(expr: &Expression<'_>, env: &LocalTypeEnv) -> String {
    match unwrap_parens(expr) {
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => "string".to_string(),
        Expression::NumericLiteral(_) => "number".to_string(),
        Expression::BooleanLiteral(_) => "boolean".to_string(),
        Expression::NullLiteral(_) => "null".to_string(),
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if name == "undefined" {
                "undefined".to_string()
            } else {
                env.vars
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_string())
            }
        }
        Expression::StaticMemberExpression(m) => {
            let (_, fields_opt) = infer_expr_type_with_fields(&m.object, env);
            if let Some(fields) = fields_opt {
                if let Some((fty, opt)) = fields.get(m.property.name.as_str()) {
                    return if *opt {
                        format!("{fty} | undefined")
                    } else {
                        fty.clone()
                    };
                }
            }
            let obj_ty = infer_js_expr_ts_type(&m.object, env);
            if (obj_ty == "string" || obj_ty.ends_with("[]")) && m.property.name == "length" {
                return "number".to_string();
            }
            "unknown".to_string()
        }
        Expression::ComputedMemberExpression(cm) => {
            if let Expression::StringLiteral(s) = unwrap_parens(&cm.expression) {
                if let Some(key) = s.value.as_str() {
                    let (_, fields_opt) = infer_expr_type_with_fields(&cm.object, env);
                    if let Some(fields) = fields_opt {
                        if let Some((fty, opt)) = fields.get(key) {
                            return if *opt {
                                format!("{fty} | undefined")
                            } else {
                                fty.clone()
                            };
                        }
                    }
                }
            }
            "unknown".to_string()
        }
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::LogicalNot => "boolean".to_string(),
            UnaryOperator::UnaryPlus | UnaryOperator::UnaryNegation | UnaryOperator::BitwiseNot => {
                "number".to_string()
            }
            UnaryOperator::Typeof => "string".to_string(),
            UnaryOperator::Void => "undefined".to_string(),
            _ => "unknown".to_string(),
        },
        Expression::BinaryExpression(b) => match b.operator {
            BinaryOperator::Equality
            | BinaryOperator::Inequality
            | BinaryOperator::StrictEquality
            | BinaryOperator::StrictInequality
            | BinaryOperator::LessThan
            | BinaryOperator::LessEqualThan
            | BinaryOperator::GreaterThan
            | BinaryOperator::GreaterEqualThan
            | BinaryOperator::In
            | BinaryOperator::Instanceof => "boolean".to_string(),
            BinaryOperator::Subtraction
            | BinaryOperator::Multiplication
            | BinaryOperator::Division
            | BinaryOperator::Remainder
            | BinaryOperator::Exponential => "number".to_string(),
            BinaryOperator::Addition => {
                let lt = infer_js_expr_ts_type(&b.left, env);
                let rt = infer_js_expr_ts_type(&b.right, env);
                if lt == "string" || rt == "string" {
                    "string".to_string()
                } else if lt == "number" && rt == "number" {
                    "number".to_string()
                } else {
                    "unknown".to_string()
                }
            }
            _ => "unknown".to_string(),
        },
        Expression::LogicalExpression(le) => {
            let lt = infer_js_expr_ts_type(&le.left, env);
            let rt = infer_js_expr_ts_type(&le.right, env);
            match le.operator {
                LogicalOperator::Coalesce => {
                    let non_null_left = lt
                        .replace(" | undefined", "")
                        .replace("undefined | ", "")
                        .replace(" | null", "")
                        .replace("null | ", "");
                    if non_null_left == "undefined" || non_null_left == "null" {
                        rt
                    } else if non_null_left == rt {
                        rt
                    } else if non_null_left == "unknown" || rt == "unknown" {
                        "unknown".to_string()
                    } else {
                        format!("{non_null_left} | {rt}")
                    }
                }
                LogicalOperator::Or => {
                    if lt == rt {
                        lt
                    } else if lt == "string | undefined" && rt == "string" {
                        "string".to_string()
                    } else {
                        "unknown".to_string()
                    }
                }
                LogicalOperator::And => rt,
            }
        }
        Expression::ConditionalExpression(ce) => {
            let ct = infer_js_expr_ts_type(&ce.consequent, env);
            let at = infer_js_expr_ts_type(&ce.alternate, env);
            if ct == at {
                ct
            } else if ct == "unknown" || at == "unknown" {
                "unknown".to_string()
            } else {
                format!("{ct} | {at}")
            }
        }
        Expression::ArrayExpression(arr) => {
            let mut elem_types = BTreeSet::new();
            for el in &arr.elements {
                match el.as_expression() {
                    Some(e) => {
                        elem_types.insert(infer_js_expr_ts_type(e, env));
                    }
                    None => {
                        elem_types.insert("unknown".to_string());
                    }
                }
            }
            if elem_types.is_empty() {
                "unknown[]".to_string()
            } else if elem_types.len() == 1 {
                let single = elem_types.into_iter().next().unwrap();
                if single.contains(' ') {
                    format!("({single})[]")
                } else {
                    format!("{single}[]")
                }
            } else {
                let joined = elem_types.into_iter().collect::<Vec<_>>().join(" | ");
                format!("({joined})[]")
            }
        }
        Expression::ObjectExpression(_) => infer_expr_type_with_fields(expr, env).0,
        Expression::CallExpression(call) => {
            if let Expression::Identifier(fn_id) = &call.callee {
                match fn_id.name.as_str() {
                    "Number" | "parseInt" | "parseFloat" => return "number".to_string(),
                    "String" => return "string".to_string(),
                    "Boolean" => return "boolean".to_string(),
                    _ => {}
                }
            }
            if let Expression::StaticMemberExpression(m) = &call.callee {
                if m.property.name == "param" && call.arguments.len() == 1 {
                    return "string".to_string();
                }
                if m.property.name == "query" && call.arguments.len() == 1 {
                    return "string | undefined".to_string();
                }
                if m.property.name == "queries" && call.arguments.len() == 1 {
                    return "string[] | undefined".to_string();
                }
                if m.property.name == "header" && call.arguments.len() == 1 {
                    return "string | undefined".to_string();
                }
                if m.property.name == "valid" && call.arguments.len() == 1 {
                    if let Some(Expression::StringLiteral(s)) =
                        call.arguments[0].as_expression().map(unwrap_parens)
                    {
                        if let Some(target) = s.value.as_str() {
                            if let Some(vt) = env.valid_targets.get(target) {
                                return vt.output_ts.clone();
                            }
                        }
                    }
                }
                let recv_ty = infer_js_expr_ts_type(&m.object, env);
                if recv_ty == "string"
                    && matches!(
                        m.property.name.as_str(),
                        "trim"
                            | "trimStart"
                            | "trimEnd"
                            | "toLowerCase"
                            | "toUpperCase"
                            | "slice"
                            | "substring"
                            | "replace"
                            | "replaceAll"
                    )
                {
                    return "string".to_string();
                }
                if recv_ty == "number" && m.property.name == "toFixed" {
                    return "string".to_string();
                }
            }
            "unknown".to_string()
        }
        _ => "unknown".to_string(),
    }
}
