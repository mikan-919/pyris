//! Core compiler library for Pyris.
//!
//! Parses Hono-compatible TypeScript/JavaScript route definitions with `oxc`,
//! builds a static route IR, and emits pre-compiled ESM `fetch` dispatch handlers.

pub mod analyzer;
pub mod client_gen;
pub mod codegen;
pub mod diagnostics;
pub mod handler_helpers;
pub mod ir;
pub mod jsx_aot;
pub mod path;
pub mod project;
pub mod sourcemap;
pub mod trie;

use std::fs;
use std::path::{Path, PathBuf};

use diagnostics::{Diagnostic, Severity};

/// Compilation options for Pyris.
#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
    /// Treat warnings (such as dynamic fallback patterns) as hard errors.
    pub strict: bool,
    /// Minify the emitted JavaScript bundle using `oxc_minifier`.
    pub minify: bool,
    /// Emit a Source Map v3 JSON string mapping generated JS lines back to the entry source.
    pub sourcemap: bool,
    /// Optional output directory used to rewrite relative passthrough imports when the
    /// compiled bundle is written to a different directory than the entry source file.
    pub out_dir: Option<PathBuf>,
}

/// Per-route AOT optimization & Zero-Context diagnostic entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteReport {
    pub order: usize,
    pub method: String,
    pub path: String,
    pub is_static: bool,
    pub zero_context: bool,
    pub is_async: bool,
    pub fused_middlewares: usize,
    /// Human-readable reason when `zero_context` is `false`.
    pub fallback_reason: Option<String>,
}

/// Per-middleware AOT fusion diagnostic entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiddlewareReport {
    pub order: usize,
    pub path: String,
    pub fused: bool,
    /// Human-readable reason when `fused` is `false`.
    pub fallback_reason: Option<String>,
}

/// Aggregated AOT optimization report emitted by Pyris (`--stats` / `--explain`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptimizationReport {
    pub total_routes: usize,
    pub zero_context_routes: usize,
    pub context_fallback_routes: usize,
    pub total_middlewares: usize,
    pub fused_middlewares: usize,
    pub context_eliminated: bool,
    pub pruned_imports: usize,
    pub output_bytes: usize,
    pub routes: Vec<RouteReport>,
    pub middlewares: Vec<MiddlewareReport>,
}

/// Output produced by the Pyris compiler.
#[derive(Debug, Clone)]
pub struct CompileOutput {
    pub code: String,
    pub sourcemap: Option<String>,
    pub app: ir::AppIR,
    pub diagnostics: Vec<Diagnostic>,
    /// Resolved cross-file dependency paths (sub-apps, JSX components, barrel files).
    pub dependencies: Vec<PathBuf>,
    /// Per-route & per-middleware AOT optimization summary (`--stats` / `--explain`).
    pub report: OptimizationReport,
}

/// Compile a single TypeScript or JavaScript Hono-compatible source file into pre-compiled ESM.
pub fn compile_source(
    source: &str,
    filename: &str,
    options: &CompileOptions,
) -> Result<CompileOutput, Vec<Diagnostic>> {
    let analyzed = analyzer::analyze_source(source, filename)?;

    let has_errors = analyzed
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error || (options.strict && d.severity == Severity::Warning));
    if has_errors {
        return Err(analyzed.diagnostics);
    }

    let (mut code, mut report) = codegen::generate_esm_with_report(&analyzed.app);
    if options.minify {
        code = codegen::minify_js(&code);
    }
    report.output_bytes = code.len();

    let sourcemap = if options.sourcemap {
        Some(sourcemap::generate_sourcemap(
            "index.js", filename, source, &code,
        ))
    } else {
        None
    };

    Ok(CompileOutput {
        code,
        sourcemap,
        app: analyzed.app,
        diagnostics: analyzed.diagnostics,
        dependencies: Vec::new(),
        report,
    })
}

/// Compile a TypeScript or JavaScript entry file, resolving cross-file `app.route()` imports.
pub fn compile_file(
    entry_path: &Path,
    options: &CompileOptions,
) -> Result<CompileOutput, Vec<Diagnostic>> {
    let mut analyzed = project::analyze_project(entry_path)?;

    let has_errors = analyzed
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error || (options.strict && d.severity == Severity::Warning));
    if has_errors {
        return Err(analyzed.diagnostics);
    }

    if let Some(out_dir) = &options.out_dir {
        let entry_dir = entry_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let target_dir = if out_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            out_dir.as_path()
        };
        for imp in &mut analyzed.app.passthrough_imports {
            *imp = project::rewrite_relative_import_specifier(imp, entry_dir, target_dir);
        }
    }

    let (mut code, mut report) = codegen::generate_esm_with_report(&analyzed.app);
    if options.minify {
        code = codegen::minify_js(&code);
    }
    report.output_bytes = code.len();

    let sourcemap = if options.sourcemap {
        let orig = fs::read_to_string(entry_path).unwrap_or_default();
        let src_name = entry_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("index.ts");
        Some(sourcemap::generate_sourcemap(
            "index.js", src_name, &orig, &code,
        ))
    } else {
        None
    };

    Ok(CompileOutput {
        code,
        sourcemap,
        app: analyzed.app,
        diagnostics: analyzed.diagnostics,
        dependencies: analyzed.dependencies,
        report,
    })
}

/// Output produced by the AOT RPC client generator (`pyris client`).
#[derive(Debug, Clone)]
pub struct ClientOutput {
    pub code: String,
    pub route_count: usize,
    pub diagnostics: Vec<Diagnostic>,
    pub dependencies: Vec<PathBuf>,
}

/// Generate a lightweight typed TypeScript RPC client from Hono-compatible source code.
pub fn generate_client_source(
    source: &str,
    filename: &str,
) -> Result<ClientOutput, Vec<Diagnostic>> {
    let analyzed = analyzer::analyze_source(source, filename)?;
    let has_errors = analyzed
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error);
    if has_errors {
        return Err(analyzed.diagnostics);
    }
    let route_count = analyzed.app.routes.len();
    let code = client_gen::generate_client_ts(&analyzed.app);
    Ok(ClientOutput {
        code,
        route_count,
        diagnostics: analyzed.diagnostics,
        dependencies: Vec::new(),
    })
}

/// Generate a lightweight typed TypeScript RPC client from an entry file (resolving cross-file `app.route()`).
pub fn generate_client_file(entry_path: &Path) -> Result<ClientOutput, Vec<Diagnostic>> {
    let analyzed = project::analyze_project(entry_path)?;
    let has_errors = analyzed
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error);
    if has_errors {
        return Err(analyzed.diagnostics);
    }
    let route_count = analyzed.app.routes.len();
    let code = client_gen::generate_client_ts(&analyzed.app);
    Ok(ClientOutput {
        code,
        route_count,
        diagnostics: analyzed.diagnostics,
        dependencies: analyzed.dependencies,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_basic_hono_ts_app() {
        let src = r#"
import { Hono } from "hono";

type User = { id: string; name: string };

const app = new Hono();

app.use("*", async (c, next) => {
  await next();
  c.header("X-Powered-By", "Pyris");
});

app.get("/", (c) => c.text("Hello Pyris!"));

app.get("/users/:id{[0-9]+}", (c) => {
  const user: User = { id: c.req.param("id")!, name: "Alice" };
  return c.json(user);
});

export default app;
"#;

        let out = compile_source(src, "index.ts", &CompileOptions::default()).unwrap();
        assert_eq!(out.app.routes.len(), 2);
        assert_eq!(out.app.middlewares.len(), 1);
        assert!(out.code.contains("pathname === \"/\""));
        assert!(out.code.contains("__pyris_is_digits(__s1)"));
        assert!(!out.code.contains("__re_0"));
        assert!(out.code.contains("export default app;"));
        // TypeScript type alias should be stripped
        assert!(!out.code.contains("type User"));
    }

    #[test]
    fn compiles_chained_routes_basepath_and_subapp() {
        let src = r#"
import { Hono } from "pyris";

const users = new Hono();
users.get("/", (c) => c.json(["alice", "bob"])).get("/:id", (c) => c.json({ id: c.req.param("id") }));

const app = new Hono();
const api = app.basePath("/api");
api.route("/users", users);
api.get("/health", (c) => c.text("ok"));

export default app;
"#;

        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        let paths: Vec<&str> = out.app.routes.iter().map(|r| r.path.raw.as_str()).collect();
        assert_eq!(paths, vec!["/api/users", "/api/users/:id", "/api/health"]);
    }

    #[test]
    fn emits_w001_on_dynamic_registration_and_fails_in_strict_mode() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
const names = ["a", "b"];
for (const n of names) {
  app.get("/" + n, (c) => c.text(n));
}
export default app;
"#;
        let non_strict = compile_source(src, "dyn.ts", &CompileOptions { strict: false, ..Default::default() }).unwrap();
        assert!(non_strict.diagnostics.iter().any(|d| d.code == "W001"));
        assert!(non_strict.code.contains("__PyrisFallbackRouter"));

        let strict_err = compile_source(src, "dyn.ts", &CompileOptions { strict: true, ..Default::default() });
        assert!(strict_err.is_err());
    }

    #[test]
    fn emits_w002_on_shadowed_dynamic_route() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/*", (c) => c.text("catch-all"));
app.get("/users/:id", (c) => c.text("never"));
export default app;
"#;
        let out = compile_source(src, "shadow.ts", &CompileOptions::default()).unwrap();
        assert!(out.diagnostics.iter().any(|d| d.code == "W002"));
    }

    #[test]
    fn tree_shakes_unused_runtime_and_minifies_trivial_app() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/", (c) => c.text("Hello Cloudflare!"));
app.get("/health", (c) => c.json({ ok: true }));
export default app;
"#;
        let out = compile_source(src, "worker.ts", &CompileOptions::default()).unwrap();
        // All routes are zero-context inlined: neither __PyrisContext nor __PyrisRequest should be emitted!
        assert!(!out.code.contains("__PyrisContext"));
        assert!(!out.code.contains("__PyrisRequest"));
        assert!(!out.code.contains("__pyris_compose_head"));

        let min = compile_source(src, "worker.ts", &CompileOptions { minify: true, ..Default::default() }).unwrap();
        assert!(min.code.len() < out.code.len());
        assert!(min.code.len() < 1024, "Expected < 1KB minified trivial worker, got {} bytes", min.code.len());
    }

    #[test]
    fn inlines_dynamic_params_query_header_and_fast_json_template() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/items/:id", (c) => c.json({
  id: c.req.param("id"),
  q: c.req.query("q") ?? "all",
  token: c.req.header("x-token") ?? null,
}));
export default app;
"#;
        let out = compile_source(src, "fast.ts", &CompileOptions::default()).unwrap();
        assert!(!out.code.contains("__PyrisContext"));
        assert!(out.code.contains("__pyris_jstr_dec("));
        assert!(out.code.contains("__pyris_jstr("));
        assert!(out.code.contains("__pyris_query(__url, __queryStart, \"q\")"));
        assert!(out.code.contains("request.headers.get(\"x-token\")"));
    }

    #[test]
    fn inlines_custom_status_redirect_nested_json_and_fused_404() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/api/*", async (c, next) => {
  await next();
  c.header("x-api", "1");
});
app.post("/api/items", (c) => c.json({ ok: true }, 201));
app.delete("/api/items/:id{[0-9]+}", (c) => c.body(null, 204));
app.get("/old", (c) => c.redirect("/new", 301));
app.get("/users/:id{[0-9]+}/tags/:tag", (c) => c.json({
  user: { id: c.req.param("id"), active: true },
  tags: [c.req.param("tag")],
}));
export default app;
"#;
        let out = compile_source(src, "opt.ts", &CompileOptions::default()).unwrap();
        assert!(!out.code.contains("__PyrisContext"));
        assert!(!out.code.contains("__re_0"));
        assert!(out.code.contains("__pyris_is_digits("));
        assert!(out.code.contains("status: 201"));
        assert!(out.code.contains("status: 204"));
        assert!(out.code.contains("status: 301"));
        assert!(out.code.contains("status: 404"));
        assert!(out.code.contains("\"x-api\": \"1\""));
        assert!(out.code.contains("__pyris_jstr_dec("));
    }

    #[test]
    fn inlines_multi_const_all_params_dead_slice_and_pure_fast_path() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/api/v1/users/:id", (c) => {
  const user = { id: c.req.param("id"), role: "member" };
  return c.json(user);
});
app.get("/api/v2/echo/:a/:b", (c) => c.json(c.req.param()));
app.delete("/api/v1/ping/:unused", (c) => c.body(null, 204));
export default app;
"#;
        let out = compile_source(src, "r4.ts", &CompileOptions::default()).unwrap();
        assert!(!out.code.contains("__PyrisContext"));
        // Pure zero-context fast path omits outer try/catch
        assert!(!out.code.contains("catch (err)"));
        // Flattened 2-way static prefix startsWith with Radix collapse for api/v1/users/ and api/v2/echo/
        assert!(out.code.contains("pathname.startsWith(\"api/v1/users/\", 1)"));
        assert!(out.code.contains("pathname.startsWith(\"api/v2/echo/\", 1)"));
        // Single-const folded into Fast-JSON template + c.req.param() zero-context
        assert!(out.code.contains("__pyris_jstr_dec("));
        // Dead slice elimination for unused :unused param
        assert!(!out.code.contains("const __s3 = pathname.slice(13)"));
    }

    #[test]
    fn round5_status_header_cors_char_classes_primitives_and_custom_not_found() {
        let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
const app = new Hono();
app.use("*", cors());
app.post("/items", (c) => {
  c.status(201);
  c.header("x-created", "1");
  return c.json({ ok: true, id: c.req.header("x-id") ?? "none" });
});
app.get("/custom", (c) => c.json({ ok: true }, 202, { "x-custom": "yes" }));
app.get("/hex/:h{[0-9a-f]+}", (c) => c.json({ h: c.req.param("h"), isLong: c.req.param("h").length > 4 }));
app.get("/slug/:s{[a-z0-9-]+}", (c) => c.text(c.req.param("s")));
app.get("/word/:w{\\w+}", (c) => c.text(c.req.param("w")));
app.notFound((c) => c.json({ error: "missing" }, 404));
export default app;
"#;
        let out = compile_source(src, "r5.ts", &CompileOptions::default()).unwrap();
        // Inline char classes emit helper functions with zero RegExp instances
        assert!(!out.code.contains("__re_0"));
        assert!(out.code.contains("__pyris_is_hex_lower("));
        assert!(out.code.contains("__pyris_is_slug("));
        assert!(out.code.contains("__pyris_is_word("));
        // c.status(201) + c.header("x-created", "1") + cors() fusion
        assert!(out.code.contains("status: 201"));
        assert!(out.code.contains("\"x-created\": \"1\""));
        assert!(out.code.contains("\"access-control-allow-origin\": \"*\""));
        // 3rd-arg static headers object
        assert!(out.code.contains("status: 202"));
        assert!(out.code.contains("\"x-custom\": \"yes\""));

        // Custom zero-context notFound without cors() eliminates __PyrisContext completely
        let nf_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/hi", (c) => c.html("<h1>" + (c.req.query("name") ?? "world") + "</h1>"));
app.notFound((c) => c.json({ error: "missing" }, 404));
export default app;
"#;
        let nf_out = compile_source(nf_src, "nf.ts", &CompileOptions::default()).unwrap();
        assert!(!nf_out.code.contains("__PyrisContext"));
        assert!(nf_out.code.contains(r#"\"error\":\"missing\""#));
        assert!(nf_out.code.contains("status: 404"));
    }

    #[test]
    fn round6_env_raw_string_methods_cors_origin_onerror_and_trie_optimizations() {
        let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
const app = new Hono();
app.use("*", cors({ origin: "https://example.com" }));
app.post("/kv/:key", (c) => c.json({
  key: c.req.param("key").toLowerCase(),
  method: c.req.method,
  hasRaw: Boolean(c.req.raw),
  envBound: String(c.env.NAMESPACE),
}));
app.get("/orgs/:org/repos/:repo", (c) => c.json({ org: c.req.param("org"), repo: c.req.param("repo") }));
app.get("/a/:x", (c) => c.text(c.req.param("x")));
app.get("/a/:x/:y", (c) => c.text(c.req.param("y")));
app.onError((err, c) => c.json({ error: err.message }, 500));
export default app;
"#;
        let out = compile_source(src, "r6.ts", &CompileOptions::default()).unwrap();
        // cors({ origin: "..." }) fuses access-control-allow-origin & vary on non-OPTIONS routes
        assert!(out.code.contains("\"access-control-allow-origin\": \"https://example.com\""));
        assert!(out.code.contains("\"vary\": \"Origin\""));
        // c.env / c.req.raw / c.req.method / String(...) / .toLowerCase() inline via Fast-JSON
        assert!(out.code.contains("__pyris_jstr("));
        // Unsigned >>> 0 range check and hoisted __pN offset in trie
        assert!(out.code.contains(">>> 0) < __plen"));
        assert!(out.code.contains("const __p3 = __e1 + 7;"));

        // Pure zero-context app with c.env + c.onError eliminates __PyrisContext completely
        let cf_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.post("/echo", (c) => c.json({ ok: true, ns: String(c.env.NS) }));
app.onError((err, c) => c.json({ error: err.message }, 500));
export default app;
"#;
        let cf_out = compile_source(cf_src, "cf.ts", &CompileOptions::default()).unwrap();
        assert!(!cf_out.code.contains("__PyrisContext"));
        assert!(!cf_out.code.contains("const __m = method;"));
        assert!(cf_out.code.contains("if (method === \"POST\")"));
        assert!(cf_out.code.contains("status: 500"));
    }

    #[test]
    fn round7_early_return_fn_expr_bearer_auth_web_response_const_fold_and_trie_defer() {
        let src = r#"
import { Hono } from "hono";
import { bearerAuth } from "hono/bearer-auth";
const app = new Hono();
app.use("/secure/*", bearerAuth({ token: "secret-123" }));
app.get("/secure/profile", (c) => c.json({ ok: true }));
app.get("/search", (c) => {
  const q = c.req.query("q");
  if (!q) return c.json({ error: "missing" }, 400);
  return c.json({ q: String(q), kind: c.req.header("x-admin") ? "admin" : "user" });
});
app.get("/fn", function(c) {
  return c.json({ ttl: 60 * 60, neg: -1, tag: `v1` });
});
app.get("/native", () => new Response("ok", { status: 201, headers: { "x-nat": "1" } }));
app.get("/native-json/:id", (c) => Response.json({ id: c.req.param("id") }, { status: 202 }));
app.get("/orgs/:org/repos/:repo/issues/:num", (c) => c.json({
  org: c.req.param("org"),
  repo: c.req.param("repo"),
  num: c.req.param("num"),
}));
export default app;
"#;
        let out = compile_source(src, "r7.ts", &CompileOptions::default()).unwrap();
        // bearerAuth inline guard
        assert!(out.code.contains("request.headers.get(\"authorization\") !== \"Bearer secret-123\""));
        assert!(out.code.contains("\"www-authenticate\": \"Bearer realm=\\\"\\\"\""));
        // early-return `if (!q)` + ternary Fast-JSON
        assert!(out.code.contains("if (!q) return"));
        assert!(out.code.contains("__pyris_jstr((request.headers.get(\"x-admin\") ?? undefined) ? \"admin\" : \"user\")"));
        // FunctionExpression + compile-time arithmetic/unary/template constant folding
        assert!(out.code.contains(r#"\"ttl\":3600,\"neg\":-1,\"tag\":\"v1\""#));
        // new Response + Response.json zero-context
        assert!(out.code.contains("new Response(\"ok\""));
        assert!(out.code.contains("__pyris_jstr_dec("));
        // Exact non-terminal ParamChild `__e1 > 6` with fused `/repos/` startsWith + `__e1 + 7`
        assert!(out.code.contains("if (__e1 > 6)"));
        assert!(out.code.contains("pathname.startsWith(\"/repos/\", __e1)"));
        assert!(out.code.contains("const __p3 = __e1 + 7;"));
    }

    #[test]
    fn round8_jsx_aot_static_component_layout_fusion_and_runtime_tree_shaking() {
        let src = r#"
import { Hono } from "hono";
import { jsxRenderer } from "hono/jsx-renderer";

const Badge = ({ label }: { label: string }) => <span className="badge">{label}</span>;
const Card = ({ name }: { name: string }) => (
  <div class="card">
    <h1>Hello {name}</h1>
    <Badge label="pro" />
    <br />
  </div>
);

const app = new Hono();
app.get("/", (c) => c.html(<main><h1>Home</h1></main>));
app.get("/u/:name", (c) => c.html(<Card name={c.req.param("name")} />));
app.use("/ssr/*", jsxRenderer(({ children }) => <html><body>{children}</body></html>));
app.get("/ssr/page/:id{[0-9]+}", (c) => c.render(<article>#{c.req.param("id")}</article>));
export default app;
"#;
        let out = compile_source(src, "r8.tsx", &CompileOptions::default()).unwrap();
        // Zero hono/jsx & hono/jsx-renderer runtime imports remain!
        assert!(!out.code.contains("hono/jsx/jsx-runtime"));
        assert!(!out.code.contains("hono/jsx-renderer"));
        // Dead local components & Context runtime completely tree-shaken!
        assert!(!out.code.contains("const Badge"));
        assert!(!out.code.contains("const Card"));
        assert!(!out.code.contains("class __PyrisContext"));
        // Static JSX pre-compiled to literal
        assert!(out.code.contains("<main><h1>Home</h1></main>"));
        // Component inlined with fused 1-pass decode+escape helper & zero try/catch overhead
        assert!(out.code.contains("__pyris_hesc_dec("));
        assert!(!out.code.contains("catch (err)"));
        assert!(out.code.contains("<span class=\\\"badge\\\">pro</span><br/></div>"));
        // jsxRenderer layout fused with regex-safe numeric param (no escaping needed)
        assert!(out.code.contains("<!DOCTYPE html><html><body><article>#"));
    }

    #[test]
    fn round9_jsx_aot_conditionals_map_style_custom_renderer_and_props() {
        let src = r##"
import { Hono } from "hono";
import { jsxRenderer } from "hono/jsx-renderer";

const ITEMS = [{ name: "A", ok: true }, { name: "B", ok: false }];
const Tag = ({ label }: { label: string }) => <em>{label}</em>;
const Panel = ({ name, isAdmin }: { name: string; isAdmin: boolean }) => (
  <section style={{ backgroundColor: "#fff", padding: 8, marginTop: 0, zIndex: 5 }}>
    <h2>{name.toUpperCase()}</h2>
    {isAdmin && <Tag label="ADM" />}
    {isAdmin ? <b>yes</b> : <i>no</i>}
    {true ? <u>on</u> : <s>off</s>}
  </section>
);

const app = new Hono();
app.get("/panel/:name/:role", (c) =>
  c.html(<Panel name={c.req.param("name")} isAdmin={c.req.param("role") === "admin"} />),
);
app.get("/list", (c) =>
  c.html(
    <ul>
      {ITEMS.map((item, idx) => (
        <li data-i={idx} class={item.ok ? "on" : "off"}>{item.name}</li>
      ))}
    </ul>,
  ),
);
app.use("/custom/*", async (c, next) => {
  c.setRenderer((content) => c.html(`<!doctype html><main>${content}</main>`));
  await next();
});
app.get("/custom/p", (c) => c.render(<p>Hi</p>));
app.use(
  "/ssr/*",
  jsxRenderer(({ children, title = "Def" }: { children?: any; title?: string }) => (
    <html><head><title>{title}</title></head><body>{children}</body></html>
  )),
);
app.get("/ssr/t/:title", (c) => c.render(<h1>X</h1>, { title: c.req.param("title") }));
export default app;
"##;
        let out = compile_source(src, "r9.tsx", &CompileOptions::default()).unwrap();
        // Zero hono/jsx runtime or Context left
        assert!(!out.code.contains("hono/jsx/jsx-runtime"), "code:\n{}", out.code);
        assert!(!out.code.contains("hono/jsx-renderer"));
        assert!(!out.code.contains("class __PyrisContext"));
        assert!(!out.code.contains("const Panel"));
        assert!(!out.code.contains("const Tag"));
        // Static style folded with Hono v5 unitless/px parity (margin-top:0px, z-index:5)
        assert!(out.code.contains("style=\"background-color:#fff;padding:8px;margin-top:0px;z-index:5\""));
        // Constant-folded ternary `true ? <u>on</u> : <s>off</s>`
        assert!(out.code.contains("<u>on</u>"));
        assert!(!out.code.contains("<s>off</s>"));
        // `.map()` inlined directly into zero-closure `for` loop with fused prefix (and `__pyris_hmap` tree-shaken)
        assert!(out.code.contains("let __m0 = \"<ul>\"; for (let __i0 = 0, __a0 = ITEMS"));
        assert!(!out.code.contains("function __pyris_hmap"));
        // Adjacent same-condition ternaries (`isAdmin && <Tag/>` + `isAdmin ? <b> : <i>`) fused into 1 ternary!
        assert!(out.code.contains("<em>ADM</em><b>yes</b>"));
        // Custom c.setRenderer fused to static HTML
        assert!(out.code.contains("<!doctype html><main><p>Hi</p></main>"));
        // jsxRenderer custom props fused with 1-pass __pyris_hesc_dec
        assert!(out.code.contains("<!DOCTYPE html><html><head><title>\" + __pyris_hesc_dec("));
    }

    #[test]
    fn round10_cse_hesc_dec_inline_map_and_hono_html_aot() {
        let src = r##"
import { Hono } from "hono";
import { html, raw } from "hono/html";

const TAGS = ["a", "<b>"];
const app = new Hono();
app.get("/tpl/:name", (c) =>
  c.html(
    html`<section><h1>${c.req.param("name")}</h1><input value="${c.req.param("name")}" />${raw("<i>ok</i>")}<ul>${TAGS.map((t) => html`<li>${t}</li>`)}</ul></section>`,
  ),
);
export default app;
"##;
        let out = compile_source(src, "r10.ts", &CompileOptions::default()).unwrap();
        // hono/html import & __PyrisContext & __pyris_hmap completely tree-shaken
        assert!(!out.code.contains("hono/html"));
        assert!(!out.code.contains("class __PyrisContext"));
        assert!(!out.code.contains("function __pyris_hmap"));
        // CSE hoisted repeated `__pyris_hesc_dec(__s1)` into `__hd1`
        assert!(out.code.contains("const __hd1 = __pyris_hesc_dec(__s1);"));
        // `.map()` inside `html` template inlined into `for` loop
        assert!(out.code.contains("for (let __i0 = 0, __a0 = TAGS"));
        // `raw("<i>ok</i>")` emitted unescaped
        assert!(out.code.contains("<i>ok</i>"));
    }

    #[test]
    fn round12_cross_file_jsx_component_aot_inlining_and_import_pruning() {
        let dir = std::env::temp_dir().join(format!("pyris_r12_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let comp_path = dir.join("ui.tsx");
        let entry_path = dir.join("index.tsx");

        std::fs::write(
            &comp_path,
            r#"
const Chip = ({ label }: { label: string }) => <span class="chip">{label}</span>;
export const Card = ({ title, tag = "v1" }: { title: string; tag?: string }) => (
  <article><h2>{title}</h2><Chip label={tag} /></article>
);
export default ({ children }: { children?: any }) => <main>{children}</main>;
"#,
        )
        .unwrap();

        std::fs::write(
            &entry_path,
            r#"
import { Hono } from "hono";
import Shell, { Card as MyCard } from "./ui";

const app = new Hono();
app.get("/p/:name", (c) => c.html(<Shell><MyCard title={c.req.param("name")} tag="aot" /></Shell>));
export default app;
"#,
        )
        .unwrap();

        let out = compile_file(&entry_path, &CompileOptions::default()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Zero imports (neither `./ui` nor `hono/jsx/jsx-runtime`) and zero `__PyrisContext`!
        assert!(!out.code.contains("./ui"), "code:\n{}", out.code);
        assert!(!out.code.contains("hono/jsx/jsx-runtime"));
        assert!(!out.code.contains("class __PyrisContext"));
        assert!(out.code.contains("<main><article><h2>\" + __pyris_hesc_dec(__s1) + \"</h2><span class=\\\"chip\\\">aot</span></article></main>"));
    }

    #[test]
    fn round13_zero_context_async_basic_auth_secure_headers_and_import_pruning() {
        let src = r#"
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
import { basicAuth } from "hono/basic-auth";

const app = new Hono();
app.use(
  "*",
  secureHeaders({
    xFrameOptions: false,
    referrerPolicy: "strict-origin-when-cross-origin",
    contentSecurityPolicy: {
      defaultSrc: ["'self'"],
      imgSrc: "'self'",
    },
  }),
);
app.use("/admin/*", basicAuth({ username: "alice", password: "secret", realm: "Admin" }));

app.post("/admin/items/:id", async (c) => {
  const { title } = await c.req.json();
  if (!title) return c.json({ error: "missing" }, 400);
  return c.json({ id: c.req.param("id"), title }, 201);
});

app.post("/echo-text", async (c) => c.text(await c.req.text()));

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        // Zero-context async inlining + official middleware import pruning
        assert!(!out.code.contains("class __PyrisContext"), "code:\n{}", out.code);
        assert!(!out.code.contains("hono/secure-headers"), "code:\n{}", out.code);
        assert!(!out.code.contains("hono/basic-auth"), "code:\n{}", out.code);
        // BasicAuth precomputed base64 ("alice:secret" -> "YWxpY2U6c2VjcmV0")
        assert!(out.code.contains("Basic YWxpY2U6c2VjcmV0"), "code:\n{}", out.code);
        assert!(out.code.contains("Basic realm=\\\"Admin\\\""), "code:\n{}", out.code);
        // Custom secureHeaders folded into static header table
        assert!(out.code.contains("strict-origin-when-cross-origin"), "code:\n{}", out.code);
        assert!(out.code.contains("default-src 'self'; img-src 'self'"), "code:\n{}", out.code);
        assert!(!out.code.contains("x-frame-options"), "code:\n{}", out.code);
        // Direct request.json() / request.text() inside async IIFE
        assert!(out.code.contains("await request.json()"), "code:\n{}", out.code);
        assert!(out.code.contains("await request.text()"), "code:\n{}", out.code);
    }

    #[test]
    fn round14_transitive_cross_file_barrel_and_async_jsx_aot() {
        let dir = std::env::temp_dir().join(format!(
            "pyris_round14_jsx_barrel_{}",
            std::process::id()
        ));
        let barrel_dir = dir.join("barrel");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&barrel_dir).unwrap();

        std::fs::write(
            barrel_dir.join("Badge.tsx"),
            r#"
export const Badge = ({ label }: { label: string }) => {
  const upper = label.toUpperCase();
  return <span class="badge">{upper}</span>;
};
"#,
        )
        .unwrap();

        std::fs::write(
            barrel_dir.join("Card.tsx"),
            r#"
import { Badge } from "./Badge";

export const Card = ({ title, tag }: { title: string; tag: string }) => {
  const heading = `Card: ${title}`;
  return (
    <article>
      <h2>{heading}</h2>
      <Badge label={tag} />
    </article>
  );
};

export const AsyncBanner = async ({ name }: { name: string }) => {
  const resolved = await Promise.resolve(name.trim());
  return <p class="banner">Hi {resolved}</p>;
};
"#,
        )
        .unwrap();

        std::fs::write(
            barrel_dir.join("index.ts"),
            r#"
export { Card as UiCard, AsyncBanner } from "./Card";
"#,
        )
        .unwrap();

        let entry_path = dir.join("index.tsx");
        std::fs::write(
            &entry_path,
            r#"
import { Hono } from "hono";
import { UiCard, AsyncBanner } from "./barrel";

const app = new Hono();
app.get("/card/:name", (c) => c.html(<UiCard title={c.req.param("name")} tag="beta" />));
app.get("/banner/:name", (c) => c.html(<AsyncBanner name={c.req.param("name")} />));
export default app;
"#,
        )
        .unwrap();

        let out = compile_file(&entry_path, &CompileOptions::default()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Transitive 3-hop barrel + multi-const + async JSX all compiled AOT with zero runtime imports!
        assert!(!out.code.contains("./barrel"), "code:\n{}", out.code);
        assert!(!out.code.contains("hono/jsx/jsx-runtime"), "code:\n{}", out.code);
        assert!(!out.code.contains("class __PyrisContext"), "code:\n{}", out.code);
        assert!(out.code.contains("const heading ="), "code:\n{}", out.code);
        assert!(out.code.contains("<span class=\\\"badge\\\">BETA</span>"), "code:\n{}", out.code);
        assert!(out.code.contains("const resolved = await Promise.resolve("), "code:\n{}", out.code);
        // Round 15: Dependency tracking includes barrel + transitive JSX files
        let dep_names: Vec<String> = out
            .dependencies
            .iter()
            .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(String::from))
            .collect();
        assert!(dep_names.contains(&"index.ts".to_string()), "deps: {dep_names:?}");
        assert!(dep_names.contains(&"Card.tsx".to_string()), "deps: {dep_names:?}");
        assert!(dep_names.contains(&"Badge.tsx".to_string()), "deps: {dep_names:?}");
    }

    #[test]
    fn round16_zod_validator_fusion_and_zero_context_cookie() {
        let src = r#"
import { Hono } from "hono";
import { z } from "zod";
import { zValidator } from "@hono/zod-validator";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";

const app = new Hono();
const userSchema = z.object({ name: z.string() });
const querySchema = z.object({ q: z.string() });
const paramSchema = z.object({ id: z.string() });

app.post("/users", zValidator("json", userSchema), (c) => {
  const data = c.req.valid("json");
  return c.json({ ok: true, name: data.name }, 201);
});

app.get("/search", zValidator("query", querySchema), (c) => {
  const { q } = c.req.valid("query");
  return c.json({ q });
});

app.get("/items/:id", zValidator("param", paramSchema), (c) => {
  const { id } = c.req.valid("param");
  return c.text(id);
});

app.get("/cookie/set", (c) => {
  setCookie(c, "sid", "v 1", { httpOnly: true, secure: true, sameSite: "Lax", maxAge: 3600, prefix: "secure" });
  return c.text("set");
});

app.get("/cookie/read", (c) => {
  const sid = getCookie(c, "sid", "secure");
  return c.json({ sid });
});

app.get("/cookie/del", (c) => {
  deleteCookie(c, "sid", { path: "/" });
  return c.text("del");
});

export default app;
"#;
        let out = compile_source(src, "test.ts", &CompileOptions::default()).unwrap();
        // Zero-Context: no __PyrisContext, no __pyris_compose, both middleware/helper imports pruned!
        assert!(!out.code.contains("class __PyrisContext"), "code:\n{}", out.code);
        assert!(!out.code.contains("@hono/zod-validator"), "code:\n{}", out.code);
        assert!(!out.code.contains("hono/cookie"), "code:\n{}", out.code);
        assert!(!out.code.contains("__pyris_compose"), "code:\n{}", out.code);
        // Fused zValidator guards & query object helper
        assert!(out.code.contains("safeParseAsync"), "code:\n{}", out.code);
        assert!(out.code.contains("__pyris_query_obj("), "code:\n{}", out.code);
        assert!(out.code.contains("__pyris_valid_json"), "code:\n{}", out.code);
        assert!(out.code.contains("__pyris_valid_query"), "code:\n{}", out.code);
        assert!(out.code.contains("__pyris_valid_param"), "code:\n{}", out.code);
        // Zero-Context cookie serialization & lookup
        assert!(
            out.code.contains("__Secure-sid=v%201; Max-Age=3600; Path=/; HttpOnly; Secure; SameSite=Lax"),
            "code:\n{}",
            out.code
        );
        assert!(
            out.code.contains("sid=; Max-Age=0; Path=/"),
            "code:\n{}",
            out.code
        );
        assert!(
            out.code.contains("__pyris_get_cookie(request, \"__Secure-sid\")"),
            "code:\n{}",
            out.code
        );
    }

    #[test]
    fn round17_jsx_aot_early_return_filter_map_and_spread_props() {
        let src = r#"
import { Hono } from "hono";

const StatusBadge = ({ status, label = "ok" }: { status: string; label?: string }) => {
  if (!status) return null;
  if (status === "error") return <span class="err">FAIL</span>;
  const upper = status.toUpperCase();
  return <span class="ok">{upper}:{label}</span>;
};

const app = new Hono();
const items = [
  { name: "alpha", active: true },
  { name: "beta", active: false },
  { name: "gamma", active: true },
];

app.get("/badge", (c) => {
  const props = { status: c.req.query("s") ?? "", label: c.req.query("l") };
  return c.html(<StatusBadge {...props} />);
});

app.get("/badge-override", (c) => {
  const props = { status: c.req.query("s") ?? "ok", label: "ignored" };
  return c.html(<StatusBadge {...props} label="pinned" />);
});

app.get("/list", (c) =>
  c.html(<ul>{items.filter((x) => x.active).map((it) => <li>{it.name}</li>)}</ul>)
);

export default app;
"#;
        let out = compile_source(src, "app.tsx", &CompileOptions::default()).unwrap();
        // Zero-Context, zero JSX runtime, zero StatusBadge definition left over
        assert!(!out.code.contains("class __PyrisContext"), "code:\n{}", out.code);
        assert!(!out.code.contains("hono/jsx"), "code:\n{}", out.code);
        assert!(!out.code.contains("const StatusBadge ="), "code:\n{}", out.code);
        // Early return `if` inside component IIFE
        assert!(out.code.contains("if (!status) return \"\";"), "code:\n{}", out.code);
        assert!(out.code.contains(r#"<span class=\"err\">FAIL</span>"#), "code:\n{}", out.code);
        // Spread props direct identifier lookup & static override folding
        assert!(out.code.contains("props?.[\"status\"]"), "code:\n{}", out.code);
        assert!(out.code.contains(":pinned</span>"), "code:\n{}", out.code);
        // `.filter().map()` fused into single loop with NO `.filter(` call!
        assert!(!out.code.contains(".filter("), "code:\n{}", out.code);
        assert!(out.code.contains("if (it.active)"), "code:\n{}", out.code);
        assert!(out.code.contains("for (let __i0 = 0"), "code:\n{}", out.code);
    }

    #[test]
    fn round20_http_exception_zero_context_and_interleaved_guards() {
        let src = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());

app.get("/secret/:id", async (c) => {
  const token = c.req.header("x-token");
  if (!token) throw new HTTPException(401, { message: "Missing token" });
  const id = c.req.param("id");
  const item = await c.env.KV.get(id);
  if (!item) throw new HTTPException(404, { message: `Missing ${id}` });
  await c.env.KV.put(`seen:${id}`, token);
  return c.json({ id, item });
});

app.get("/teapot", (c) => {
  throw new HTTPException(418, { message: "I'm a teapot" });
});

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext"),
            "expected Zero-Context output:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/http-exception"),
            "expected HTTPException import pruned:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/powered-by"),
            "expected poweredBy import pruned:\n{}",
            out.code
        );
        assert!(
            out.code.contains("\"Missing token\""),
            "expected inlined 401 HTTPException:\n{}",
            out.code
        );
        assert!(
            out.code.contains("\"I'm a teapot\""),
            "expected inlined 418 HTTPException:\n{}",
            out.code
        );

        // When app.onError IS registered, HTTPException must NOT be inlined so onError still runs
        let with_on_error = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";

const app = new Hono();
app.onError((err, c) => c.json({ caught: err.message }, 500));
app.get("/boom", () => {
  throw new HTTPException(403, { message: "Denied" });
});
export default app;
"#;
        let out2 = compile_source(with_on_error, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            out2.code.contains("hono/http-exception"),
            "expected HTTPException kept when app.onError is present:\n{}",
            out2.code
        );
    }

    #[test]
    fn round21_csrf_fusion_and_zod_header_cookie() {
        let src = r#"
import { Hono } from "hono";
import { csrf } from "hono/csrf";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const app = new Hono();
app.use("*", csrf({ origin: ["https://app.example.com"], secFetchSite: ["same-origin", "same-site"] }));

const hdrSchema = z.object({ "x-client-id": z.string().min(3) });
const cookieSchema = z.object({ sid: z.string().min(4) });

app.get("/health", (c) => c.text("ok"));
app.post("/submit", (c) => c.json({ ok: true }));
app.get("/hdr", zValidator("header", hdrSchema), (c) => {
  const h = c.req.valid("header");
  return c.json({ client: h["x-client-id"] });
});
app.get("/ck", zValidator("cookie", cookieSchema), (c) => {
  const ck = c.req.valid("cookie");
  return c.json({ sid: ck.sid });
});

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext"),
            "expected Zero-Context output:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/csrf"),
            "expected hono/csrf import pruned:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("@hono/zod-validator"),
            "expected @hono/zod-validator import pruned:\n{}",
            out.code
        );
        assert!(
            out.code.contains("Object.fromEntries(request.headers)"),
            "expected header validator fast path:\n{}",
            out.code
        );
        assert!(
            out.code.contains("__pyris_cookies_obj(request)"),
            "expected cookie validator fast path:\n{}",
            out.code
        );
        assert!(
            out.code.contains("return new Response(\"Forbidden\""),
            "expected inlined CSRF 403 guard:\n{}",
            out.code
        );
    }

    #[test]
    fn round22_request_id_aot_fusion_and_var_promotion() {
        let src = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("*", requestId({ limitLength: 64, headerName: "X-Trace-Id" }));

app.get("/trace", (c) => {
  return c.json({ id: c.get("requestId"), varId: c.var.requestId });
});

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext"),
            "expected Zero-Context output:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/request-id"),
            "expected hono/request-id import pruned:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/powered-by"),
            "expected hono/powered-by import pruned:\n{}",
            out.code
        );
        assert!(
            out.code.contains("crypto.randomUUID()"),
            "expected inlined crypto.randomUUID():\n{}",
            out.code
        );
        assert!(
            out.code.contains("__r.headers.set(\"x-trace-id\", __pyris_req_id)"),
            "expected dynamic x-trace-id header:\n{}",
            out.code
        );
    }

    #[test]
    fn round23_custom_c_set_middleware_var_promotion() {
        let src = r#"
import { Hono } from "hono";
import { getCookie } from "hono/cookie";

const app = new Hono();

app.use("*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "public");
  c.set("role", "guest");
  c.header("X-MW", "fused");
  await next();
});

app.use("/admin/*", async (c, next) => {
  c.set("role", "admin");
  c.set("sid", getCookie(c, "sid") ?? "anon");
  await next();
});

app.get("/whoami", (c) => {
  return c.json({ tenant: c.get("tenant"), role: c.var.role });
});

app.get("/admin/panel", (c) => {
  return c.json({ tenant: c.var.tenant, role: c.get("role"), sid: c.var.sid });
});

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext"),
            "expected 100% Zero-Context output:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("__pyris_compose"),
            "expected middleware compose eliminated:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/cookie"),
            "expected hono/cookie import pruned:\n{}",
            out.code
        );
        assert!(
            out.code.contains("const __pyris_var_0 ="),
            "expected promoted local var __pyris_var_0:\n{}",
            out.code
        );
        assert!(
            out.code.contains("__pyris_get_cookie(request, \"sid\")"),
            "expected inlined getCookie inside c.set:\n{}",
            out.code
        );
    }

    #[test]
    fn round24_custom_guard_middleware_fusion_and_alpha_renaming() {
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { HTTPException } from "hono/http-exception";

const app = new Hono();

app.use("*", poweredBy({ serverName: "Pyris" }));

app.use("/api/*", async (c, next) => {
  const key = c.req.header("x-api-key");
  if (key !== "secret-key") return c.json({ error: "Unauthorized" }, 401);
  c.set("apiKey", key);
  await next();
});

app.use("/api/admin/*", async (c, next) => {
  const key = c.req.header("x-admin-key");
  if (key !== "root") throw new HTTPException(403, { message: "Admin only" });
  c.set("adminKey", key);
  await next();
});

app.get("/api/admin/stats", (c) => {
  return c.json({ apiKey: c.get("apiKey"), adminKey: c.var.adminKey });
});

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext"),
            "expected 100% Zero-Context output:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("__pyris_compose"),
            "expected middleware compose eliminated:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/http-exception"),
            "expected hono/http-exception import pruned:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/powered-by"),
            "expected hono/powered-by import pruned:\n{}",
            out.code
        );
        assert!(
            out.code.contains("request.headers.get(\"x-api-key\") !== \"secret-key\"")
                && out.code.contains("request.headers.get(\"x-admin-key\") !== \"root\"")
                && out.code.contains("{\\\"apiKey\\\":\\\"secret-key\\\",\\\"adminKey\\\":\\\"root\\\"}"),
            "expected inlined header guards and guard-proven constant-folded JSON:\n{}",
            out.code
        );
        assert!(
            out.code.contains("\"Admin only\""),
            "expected inlined HTTPException 403 guard:\n{}",
            out.code
        );
    }

    #[test]
    fn round25_full_cors_aot_fusion_and_preflight() {
        let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
import { poweredBy } from "hono/powered-by";

const app = new Hono();

app.use("*", poweredBy({ serverName: "Pyris" }));
app.use(
  "/api/*",
  cors({
    origin: ["https://a.example.com", "https://b.example.com"],
    allowMethods: ["GET", "POST", "OPTIONS"],
    allowHeaders: ["Authorization", "Content-Type"],
    exposeHeaders: ["X-Total-Count"],
    credentials: true,
    maxAge: 600,
  }),
);

app.get("/api/items", (c) => c.json({ ok: true }));

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext"),
            "expected 100% Zero-Context output:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/cors"),
            "expected hono/cors import pruned:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("hono/powered-by"),
            "expected hono/powered-by import pruned:\n{}",
            out.code
        );
        assert!(
            out.code.contains("if (method === \"OPTIONS\"")
                && out.code.contains("return new Response(null,"),
            "expected AOT OPTIONS preflight guard:\n{}",
            out.code
        );
        assert!(
            out.code.contains("\"access-control-max-age\": \"600\""),
            "expected maxAge 600 in preflight headers:\n{}",
            out.code
        );
        assert!(
            out.code.contains("\"access-control-allow-credentials\": \"true\""),
            "expected credentials header:\n{}",
            out.code
        );
    }

    #[test]
    fn round26_async_custom_middleware_await_guard_and_set() {
        let src = r#"
import { Hono } from "hono";
import { getCookie } from "hono/cookie";

async function verifySession(sid: string) {
  return sid === "ok" ? { id: "u1" } : null;
}

const app = new Hono();

app.use("/me/*", async (c, next) => {
  const sid = getCookie(c, "sid");
  if (!sid) return c.json({ error: "No session" }, 401);
  const user = await verifySession(sid);
  if (!user) return c.json({ error: "Invalid" }, 401);
  c.set("user", user);
  await next();
});

app.get("/me/profile", (c) => {
  return c.json({ user: c.get("user") });
});

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.code.contains("const __pyris_m0_user = await verifySession(__pyris_m0_sid);"),
            "expected inlined async middleware await & alpha-renaming:\n{}",
            out.code
        );
        assert!(
            out.code.contains("__pyris_jkv(\"\\\"user\\\":\", __pyris_m0_user, \"\")"),
            "expected c.set promoted directly from async local without redundant __pyris_var_0:\n{}",
            out.code
        );
        assert!(
            out.code.contains("if (pathname === \"/me/profile\")"),
            "expected Zero-Context route dispatch for /me/profile:\n{}",
            out.code
        );
    }

    #[test]
    fn fuses_dedicated_options_cors_preflight_fast_path_with_unrelated_async_mw() {
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { cors } from "hono/cors";

async function lookup(id: string) {
  return id;
}

const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("/api/*", cors({
  origin: "https://example.com",
  allowMethods: ["GET", "POST", "OPTIONS"],
  allowHeaders: ["Authorization"],
  credentials: true,
  maxAge: 600,
}));
app.use("/async-auth/*", async (c, next) => {
  const v = await lookup(c.req.header("x-id") ?? "");
  if (!v) return c.text("denied", 401);
  await next();
});
app.use("/blocked/*", async (c, next) => {
  if (!c.req.header("x-ok")) return c.text("blocked", 403);
  await next();
});
app.use("/blocked/*", cors({ origin: "*" }));

app.get("/api/ping", (c) => c.json({ ok: true }));
app.get("/async-auth/me", (c) => c.text("ok"));
app.get("/blocked/item", (c) => c.text("ok"));

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.report.context_eliminated,
            "expected unified 404 fusion to eliminate __PyrisContext completely:\n{}",
            out.code
        );
        assert!(
            out.code.contains("if (pathname === \"/api\" || pathname.startsWith(\"/api/\")) { if (method === \"OPTIONS\") return new Response(null,"),
            "expected fused OPTIONS branch for /api/*:\n{}",
            out.code
        );
        assert!(
            out.code.contains("if (pathname === \"/blocked\" || pathname.startsWith(\"/blocked/\")) { if (!request.headers.get(\"x-ok\")) return __isHead ? new Response(null,")
                && out.code.contains(": new Response(\"blocked\","),
            "must run /blocked/* guard middleware before cors() preflight:\n{}",
            out.code
        );

        // Also verify dedicated OPTIONS fast path when a genuinely unfusable external middleware exists
        let src_with_ext = src.replace(
            "const app = new Hono();",
            "declare const externalLegacyMw: any;\nconst app = new Hono();\napp.use(\"/legacy/*\", externalLegacyMw);",
        );
        let out_ext =
            compile_source(&src_with_ext, "app_ext.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_ext.code.contains("if (method === \"OPTIONS\") {\n      if (pathname === \"/api\" || pathname.startsWith(\"/api/\")) return new Response(null,"),
            "expected dedicated OPTIONS fast path for /api/* with unfused external mw:\n{}",
            out_ext.code
        );
        assert!(
            !out_ext.code.contains("if (pathname === \"/blocked\" || pathname.startsWith(\"/blocked/\")) return new Response(null,"),
            "must NOT fast-path /blocked/* when an overlapping guard middleware precedes cors():\n{}",
            out_ext.code
        );
    }

    #[test]
    fn round28_hono_validator_zero_context_fusion_and_sync_query() {
        let src = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const app = new Hono();

app.get(
  "/search",
  validator("query", (value, c) => {
    const q = value.q;
    if (!q) return c.json({ error: "q required" }, 400);
    return { q: String(q).trim() };
  }),
  (c) => {
    const { q } = c.req.valid("query");
    return c.json({ q });
  },
);

app.post(
  "/items/:id",
  validator("param", (p) => ({ id: Number(p.id) })),
  validator("json", (body, c) => {
    if (typeof body.name !== "string") return c.text("bad name", 400);
    return { name: body.name };
  }),
  (c) => {
    const p = c.req.valid("param");
    const j = c.req.valid("json");
    return c.json({ id: p.id, name: j.name }, 201);
  },
);

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/validator"),
            "expected hono/validator import pruned:\n{}",
            out.code
        );
        assert!(
            out.code.contains("if (pathname === \"/search\") { const __pyris_hv0_q ="),
            "expected sync Zero-Context query validator without async IIFE:\n{}",
            out.code
        );
        assert!(
            out.code.contains("const __pyris_valid_param =") && out.code.contains("const __pyris_valid_json ="),
            "expected chained param + json validator fusion:\n{}",
            out.code
        );
    }

    #[test]
    fn round29_fast_json_numbers_typeof_and_jkv() {
        let src = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";

const app = new Hono();
app.use("/stats/*", requestId());

app.get("/stats/:id", (c) => {
  const extra = c.req.header("x-extra");
  return c.json({
    ok: true,
    id: Number(c.req.param("id")),
    ts: Date.now(),
    kind: typeof extra,
    rid: c.get("requestId"),
    extra,
  });
});

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.code.contains("__pyris_jnum(Number(")
                && out.code.contains("__pyris_jkv(")
                && out.code.contains("\\\"rid\\\":\\\"\" + __pyris_req_id + \"\\\"")
                && !out.code.contains("hono/request-id")
                && !out.code.contains("class __PyrisContext"),
            "expected Fast-JSON AOT serialization + scoped requestId 404 fusion + full tree-shaking:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("JSON.stringify({"),
            "expected no intermediate wrapper object allocation:\n{}",
            out.code
        );
    }

    #[test]
    fn round30_async_guard_404_fusion_prunes_context_and_imports() {
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { getCookie } from "hono/cookie";

async function checkSession(sid: string) {
  return sid === "ok" ? { id: 1 } : null;
}

const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("/api/*", cors({ origin: "https://example.com" }));
app.use("/trace/*", requestId({ limitLength: 36 }));
app.use("/async-auth/*", async (c, next) => {
  const sid = getCookie(c, "sid");
  if (!sid) return c.json({ error: "no sid" }, 401);
  const user = await checkSession(sid);
  if (!user) return c.json({ error: "bad sid" }, 401);
  c.set("user", user);
  await next();
});

app.get("/api/ping", (c) => c.json({ pong: true }));
app.get("/trace/info", (c) => c.json({ id: c.get("requestId") }));
app.get("/async-auth/me", (c) => c.json({ user: c.get("user") }));

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext")
                && !out.code.contains("hono/powered-by")
                && !out.code.contains("hono/cors")
                && !out.code.contains("hono/request-id")
                && !out.code.contains("hono/cookie"),
            "expected 100% Zero-Context + all official middleware imports pruned:\n{}",
            out.code
        );
        assert!(
            out.code.contains("if (pathname === \"/async-auth\" || pathname.startsWith(\"/async-auth/\")) { const __pyris_nf3_sid = __pyris_get_cookie(request, \"sid\"); if (!__pyris_nf3_sid) return new Response(")
                && out.code.contains("return (async () => { try { const __pyris_nf3_user = await checkSession(__pyris_nf3_sid);"),
            "expected scoped async 404 guard with sync-first cookie check before async IIFE:\n{}",
            out.code
        );
    }

    #[test]
    fn round31_prebuilt_headers_and_dynamic_clone() {
        let src = r#"
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
import { requestId } from "hono/request-id";

const app = new Hono();
app.get("/json", (c) => c.json({ ok: true }));
app.use("/sec/*", secureHeaders());
app.use("/sec/*", requestId());
app.get("/sec/info", (c) => c.json({ id: c.get("requestId") }));

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.code.contains("const __JSON_200 = { status: 200, headers: new Headers("),
            "expected prebuilt Headers in __JSON_200:\n{}",
            out.code
        );
        assert!(
            out.code.contains("const __HDR_0 = { status: 200, headers: new Headers("),
            "expected prebuilt Headers in __HDR_0:\n{}",
            out.code
        );
        assert!(
            out.code.contains("new Response(\"{\\\"id\\\":\\\"\" + __pyris_req_id + \"\\\"}\", __HDR_0)")
                && out.code.contains("__r.headers.set(\"x-request-id\", __pyris_req_id)")
                && !out.code.contains("new Headers(__HDR_0.headers)"),
            "expected dynamic header route to mutate Response headers directly from prebuilt __HDR_0:\n{}",
            out.code
        );
    }

    #[test]
    fn round32_zero_alloc_cookie_and_csrf_short_circuit() {
        let src = r#"
import { Hono } from "hono";
import { csrf } from "hono/csrf";
import { getCookie } from "hono/cookie";

const app = new Hono();
app.use("/csrf/*", csrf({ origin: ["https://a.example.com", "https://b.example.com"] }));
app.post("/csrf/submit", (c) => c.json({ sid: getCookie(c, "sid") ?? "none" }));

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("header.split(\";\")"),
            "expected zero-alloc indexOf cookie scanner without split:\n{}",
            out.code
        );
        assert!(
            out.code.contains("if (request.headers.get(\"sec-fetch-site\") !== \"same-origin\" && ((__co) => __co !== \"https://a.example.com\" && __co !== \"https://b.example.com\")"),
            "expected CSRF guard to omit redundant method check and short-circuit on sec-fetch-site/origin before content-type regex:\n{}",
            out.code
        );
    }

    #[test]
    fn round33_radix_branch_collapse_and_known_string_var_fast_json() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();
app.use("/api/v1/*", async (c, next) => {
  const key = c.req.header("x-api-key");
  if (key !== "secret") return c.json({ error: "no" }, 401);
  c.set("apiKey", key);
  c.set("tenant", c.req.header("x-tenant") ?? "public");
  await next();
});
app.get("/api/v1/items/:id", (c) => c.json({ key: c.get("apiKey"), tenant: c.get("tenant") }));
app.get("/orgs/:org/repos/:repo", (c) => c.text(`${c.req.param("org")}/${c.req.param("repo")}`));

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.code.contains("pathname.startsWith(\"api/v1/items/\", 1)"),
            "expected multi-segment radix collapse in 2-way startsWith dispatch:\n{}",
            out.code
        );
        assert!(
            !out.code.contains("__pyris_jkv")
                && out.code.contains(
                    "\"{\\\"key\\\":\\\"secret\\\",\\\"tenant\\\":\" + __pyris_jstr(__pyris_var_0) + \"}\""
                ),
            "expected guard-proven key constant-folded and known-string tenant compiled directly to __pyris_jstr:\n{}",
            out.code
        );
        assert!(
            out.code.contains("request.headers.get(\"x-tenant\") ?? \"public\""),
            "expected redundant `?? undefined` eliminated before `?? \"public\"`:\n{}",
            out.code
        );
    }

    #[test]
    fn round34_sync_async_split_const_prop_and_trie_const_offset() {
        let src = r#"
import { Hono } from "hono";
import { getCookie } from "hono/cookie";

async function verifySession(sid: string) {
  return sid === "valid" ? "alice" : null;
}

const app = new Hono();
app.use("/session/*", async (c, next) => {
  const sid = getCookie(c, "sid");
  if (!sid) return c.json({ error: "no session" }, 401);
  const user = await verifySession(sid);
  if (!user) return c.json({ error: "bad session" }, 401);
  c.set("user", user);
  await next();
});
app.get("/session/me", (c) => c.json({ user: c.get("user") }));
app.get("/ssr/users/:id", (c) => c.text(c.req.param("id")));
app.get("/ssr/posts/:id", (c) => c.text(c.req.param("id")));
app.get("/api/users/:id", (c) => c.text(c.req.param("id")));
app.get("/orgs/:id", (c) => c.text(c.req.param("id")));
app.get("/teams/:id", (c) => c.text(c.req.param("id")));

export default app;
"#;
        let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.code.contains("const __pyris_m0_sid = __pyris_get_cookie(request, \"sid\"); if (!__pyris_m0_sid) return")
                && out.code.contains("return (async () => { try { const __pyris_m0_user = await verifySession(__pyris_m0_sid);"),
            "expected leading pure sync cookie guard to run before async IIFE:\n{}",
            out.code
        );
        assert!(
            out.code.contains("switch (pathname.charCodeAt(1))")
                && out.code.contains("case 115:")
                && out.code.contains("pathname.startsWith(\"users/\", 5)")
                && out.code.contains("if (11 < __plen && pathname.indexOf(\"/\", 11) === -1)")
                && !out.code.contains("const __n0 ="),
            "expected switch static cases to fold constant offsets and eliminate dead __n0:\n{}",
            out.code
        );
    }

    #[test]
    fn round35_trie_slash_gating_and_offset_folding() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/animals/:type?", (c) => c.text(c.req.param("type") ?? "all"));
app.get("/orgs/:org/repos/:repo/issues/:num", (c) =>
  c.json({ org: c.req.param("org"), repo: c.req.param("repo"), num: c.req.param("num") })
);
app.get("/users/:id", (c) => c.text(c.req.param("id")));
app.get("/static/*", (c) => c.text(c.req.path));
export default app;
"#;
        let out = compile_source(src, "r35.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("const __n0 =")
                && out.code.contains("if (__plen === 8 && pathname.startsWith(\"animals\", 1))")
                && out.code.contains("if (9 < __plen && pathname.indexOf(\"/\", 9) === -1)"),
            "expected terminal+child static case (/animals/:type?) to use __plen === 8 and constant offset 9 without __n0:\n{}",
            out.code
        );
        assert!(
            out.code.contains("pathname.startsWith(\"/repos/\", __e1)")
                && out.code.contains("const __p3 = __e1 + 7;")
                && out.code.contains("pathname.startsWith(\"/issues/\", __e3)")
                && out.code.contains("const __p5 = __e3 + 8;")
                && !out.code.contains("if (6 < __plen)"),
            "expected single_non_terminal_param to omit redundant len guard and fuse /prefix/ + __eN + k:\n{}",
            out.code
        );
    }

    #[test]
    fn round36_request_id_safe_raw_and_jsx_pure_string_methods() {
        let src = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
const app = new Hono();
app.use("/trace/*", requestId());
app.get("/trace/info", (c) => c.json({ id: c.get("requestId"), kind: typeof c.req.header("x-foo") }));
app.get("/hello/:name", (c) => c.html(<h1>{c.req.param("name").toUpperCase()}</h1>));
export default app;
"#;
        let out = compile_source(src, "r36.tsx", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__pyris_jstr")
                && out.code.contains("\\\"id\\\":\\\"\" + __pyris_req_id + \"\\\",\\\"kind\\\":\\\"\" + (typeof")
                && !out.code.contains("catch (err)"),
            "expected __pyris_req_id + typeof to skip __pyris_jstr and pure .toUpperCase() JSX to skip try/catch:\n{}",
            out.code
        );
    }

    #[test]
    fn round37_jsx_map_no_try_local_known_string_and_mw_alias_elision() {
        let src = r#"
import { Hono } from "hono";
const ITEMS = [{ name: "a", active: true }];
const app = new Hono();
app.get("/list", (c) => c.html(<ul>{ITEMS.map((item, idx) => <li data-idx={idx}>{item.name}</li>)}</ul>));
app.get("/kv/:key", async (c) => {
  const key = c.req.param("key");
  const value = await c.env.KV.get(key);
  return c.json({ key, value });
});
app.put("/kv/:key", async (c) => {
  const key = c.req.param("key");
  const body = await c.req.text();
  return c.json({ ok: true, key, body }, 201);
});
export default app;
"#;
        let out = compile_source(src, "r37.tsx", &CompileOptions::default()).unwrap();
        // /list has no user function call -> no outer try/catch on __pyris_fetch
        assert!(
            !out.code.contains("} catch (err) {\n    return (err && typeof err.getResponse"),
            "expected pure .map() JSX route not to force outer fetch try/catch:\n{}",
            out.code
        );
        // GET /kv/:key uses Fast-JSON with __pyris_jstr(key) instead of JSON.stringify({ key, value })
        assert!(
            !out.code.contains("JSON.stringify({\n")
                && out.code.contains("\"{\\\"key\\\":\" + __pyris_jstr(key)"),
            "expected local `const key = c.req.param('key')` to enable Fast-JSON for {{ key, value }}:\n{}",
            out.code
        );
        // PUT /kv/:key uses __pyris_jstr(key) and __pyris_jstr(body) without __pyris_jkv
        assert!(
            out.code.contains("\"{\\\"ok\\\":true,\\\"key\\\":\" + __pyris_jstr(key) + \",\\\"body\\\":\" + __pyris_jstr(body) + \"}\""),
            "expected `await c.req.text()` local `body` and `key` to skip __pyris_jkv:\n{}",
            out.code
        );
    }

    #[test]
    fn round38_truthy_guard_fast_json_hv_static_access_and_nf_mws() {
        let src = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";
import { HTTPException } from "hono/http-exception";

const app = new Hono();

app.get("/guarded/:id", async (c) => {
  const token = c.req.header("x-api-key");
  if (!token) throw new HTTPException(401, { message: "Unauthorized" });
  const valid = await Promise.resolve(c.req.param("id") === "42" ? "ok" : null);
  return c.json({ token, item: valid });
});

app.get(
  "/vh",
  validator("header", (h, c) => {
    const role = h["x-role"];
    if (role !== "editor") return c.text("forbidden", 403);
    return { role };
  }),
  validator("cookie", (ck) => ({ sid: ck.sid ?? "anon" })),
  (c) => c.json({ header: c.req.valid("header"), cookie: c.req.valid("cookie") }),
);

export default app;
"#;
        let out = compile_source(src, "r38.ts", &CompileOptions::default()).unwrap();
        // Truthy guard on nullish string `token` enables Fast-JSON for `{ token, item: valid }`
        assert!(
            out.code.contains("\"{\\\"token\\\":\" + __pyris_jstr(token) + __pyris_jkv(\"\\\"item\\\":\", valid, \",\") + \"}\""),
            "expected `if (!token)` truthy guard to promote header local to known_string_vars:\n{}",
            out.code
        );
        // hono/validator("header" | "cookie") single static property reads skip Object.fromEntries & __pyris_cookies_obj
        assert!(
            !out.code.contains("Object.fromEntries(request.headers)")
                && !out.code.contains("__pyris_cookies_obj(")
                && out.code.contains("request.headers.get(\"x-role\")")
                && out.code.contains("__pyris_get_cookie(request, \"sid\")"),
            "expected validator header/cookie static accesses to skip full object materialization:\n{}",
            out.code
        );

        let src_nf = r#"
import { Hono } from "hono";
import { jwt } from "hono/jwt";
import { compress } from "hono/compress";
const app = new Hono();
app.use("*", jwt({ secret: "s", alg: "RS256" }));
app.use("/etag/*", compress());
app.get("/", (c) => c.text("ok"));
export default app;
"#;
        let out_nf = compile_source(src_nf, "r38_nf.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_nf.code.contains("__nfMws")
                && out_nf.code.contains("if (pathname === \"/etag\" || pathname.startsWith(\"/etag/\")) return __pyris_compose2(__h_0, __h_1,")
                && out_nf.code.contains("return __pyris_compose2(__h_0, __pyris_not_found,"),
            "expected leading global middleware + single scoped 404 to use direct __pyris_compose2 without __nfMws:\n{}",
            out_nf.code
        );
    }

    #[test]
    fn round39_jstr_n_prebuilt_const_dedup_hv_param_and_compose_shake() {
        let src = r#"
import { Hono } from "hono";
import { getCookie } from "hono/cookie";
import { validator } from "hono/validator";
import { jwt } from "hono/jwt";

const app = new Hono();

app.get("/ck", (c) => c.json({ sid: getCookie(c, "sid") ?? null }));

app.get(
  "/vp/:id",
  validator("param", (p) => ({ id: Number(p.id), missing: p.other })),
  (c) => c.json({ p: c.req.valid("param") }),
);

app.use("/etag/*", jwt({ secret: "s", alg: "RS256" }));
app.get("/etag/hi", (c) => c.text("hi"));

export default app;
"#;
        let out = compile_source(src, "r39.ts", &CompileOptions::default()).unwrap();
        // 1. Single evaluation of getCookie via __pyris_jstr_n instead of duplicate call
        assert!(
            out.code.contains("function __pyris_jstr_n(s)")
                && out
                    .code
                    .contains("__pyris_jstr_n(__pyris_get_cookie(request, \"sid\"))"),
            "expected non-ident nullish coalesce to use single-eval __pyris_jstr_n:\n{}",
            out.code
        );
        // 2. hono/validator("param") static property access skips object allocation
        assert!(
            out.code.contains("Number((__s1.indexOf(\"%\") === -1 ? __s1 : __pyris_decode(__s1)))")
                && out.code.contains("missing: undefined")
                && !out.code.contains("{ \"id\": __pyris_decode(__s1) }"),
            "expected validator('param') static property access to skip param object allocation:\n{}",
            out.code
        );
        // 3. PrebuiltHeaders deduplicates against __JSON_200 and __NOT_FOUND_404
        assert!(
            !out.code.contains("const __HDR_0 = { status: 200, headers: new Headers({ \"content-type\": \"application/json; charset=UTF-8\" }) }")
                && !out.code.contains("const __HDR_0 = { status: 404 }"),
            "expected PrebuiltHeaders to reuse __JSON_200 / __NOT_FOUND_404:\n{}",
            out.code
        );
        // 4. Post-codegen tree-shaking prunes unused __pyris_compose_head and __pyris_single while keeping __pyris_compose2
        assert!(
            !out.code.contains("function __pyris_compose_head(")
                && !out.code.contains("function __pyris_single(")
                && out.code.contains("function __pyris_compose2("),
            "expected unused __pyris_compose_head and __pyris_single to be tree-shaken while __pyris_compose2 is kept:\n{}",
            out.code
        );
    }

    #[test]
    fn round40_leading_jkv_t_leaf_only_multi_param_compound_and_default_if() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.post("/echo", async (c) => {
  const body = await c.req.text();
  return c.json({ token: c.req.header("x-token"), body });
});

app.get("/books/:id{[0-9]+}", (c) => c.text(`num-${c.req.param("id")}`));
app.get("/books/:slug", (c) => c.text(`slug-${c.req.param("slug")}`));
app.get("/files/:name.:ext", (c) => c.json({ name: c.req.param("name"), ext: c.req.param("ext") }));
app.all("/any", (c) => c.text("any"));

export default app;
"#;
        let out = compile_source(src, "r40.ts", &CompileOptions::default()).unwrap();
        // 1. Leading unknown-type property before guaranteed property uses __pyris_jkv_t instead of JSON.stringify
        assert!(
            out.code.contains("function __pyris_jkv_t(k, v)")
                && out.code.contains("__pyris_jkv_t(\"\\\"token\\\":\",")
                && out.code.contains("\"\\\"body\\\":\" + __pyris_jstr(body) + \"}\"")
                && !out.code.contains("JSON.stringify({"),
            "expected leading maybe-undefined property to emit __pyris_jkv_t Fast-JSON:\n{}",
            out.code
        );
        // 2. Multi-param & compound terminal-only nodes share a single slash-gated slice without __e1/__n1
        assert!(
            out.code.contains("if (7 < __plen && pathname.indexOf(\"/\", 7) === -1)")
                && !out.code.contains("const __n1 =")
                && !out.code.contains("const __e1 ="),
            "expected leaf-only multi-param and compound trie nodes to skip __e1/__n1:\n{}",
            out.code
        );
        // 3. `default:` block emits `if (pathname === ...)` instead of 1-case `switch (pathname)`
        assert!(
            out.code.contains("if (pathname === \"/any\")")
                && !out.code.contains("default: {\n        switch (pathname)"),
            "expected default method block with <=2 static routes to emit if instead of switch:\n{}",
            out.code
        );
    }

    #[test]
    fn round41_binary_prefix_flatten_jsx_no_empty_concat_header_cmp_and_tpl_fold() {
        let src = r#"
import { Hono } from "hono";

const Badge = ({ label }: { label: string }) => {
  if (!label) return null;
  return <span>{label}</span>;
};

const app = new Hono();

app.use("/fall", async (c, next) => {
  c.set("tag", "yes");
  await next();
});

app.get("/api/v1/items/:id", (c) => c.text(c.req.param("id")));
app.get("/api/v2/items/:id", (c) => c.text(c.req.param("id")));

app.post("/badge/:label", (c) => c.html(<Badge label={c.req.param("label")} />));

app.get("/admin", (c) => {
  if (c.req.header("x-admin") !== "secret") return c.text("no", 403);
  if (!c.req.header("x-trace")) return c.text("trace", 400);
  return c.text("ok");
});

app.get("/fall", (c) => c.text(`fall:${c.get("tag")}`));

export default app;
"#;
        let out = compile_source(src, "r41.tsx", &CompileOptions::default()).unwrap();
        // 1. Binary static prefix chain flattened (`api/` + `v1/items/` -> `api/v1/items/`)
        assert!(
            out.code.contains("pathname.startsWith(\"api/v1/items/\", 1)")
                && out.code.contains("pathname.startsWith(\"api/v2/items/\", 1)")
                && !out.code.contains("pathname.startsWith(\"api/\", 1)"),
            "expected flattened binary static prefix startsWith:\n{}",
            out.code
        );
        // 2. Guaranteed-string JSX IIFE omits redundant `"" + (...)`
        assert!(
            !out.code.contains("\"\" + ("),
            "expected JSX AOT guaranteed-string IIFE to omit leading empty-string concat:\n{}",
            out.code
        );
        // 3. `request.headers.get(...)` strips redundant `?? undefined` in `!== "lit"` and unary `!`
        assert!(
            out.code.contains("request.headers.get(\"x-admin\") !== \"secret\"")
                && out.code.contains("!request.headers.get(\"x-trace\")")
                && !out.code.contains("?? undefined"),
            "expected null-insensitive header comparisons to strip ?? undefined:\n{}",
            out.code
        );
        // 4. Constant-folded template literal `` `fall:${"yes"}` `` folds to `"fall:yes"`
        assert!(
            out.code.contains("new Response(\"fall:yes\"")
                && !out.code.contains("`fall:"),
            "expected constant template literal to fold to string literal:\n{}",
            out.code
        );
    }

    #[test]
    fn round42_zero_alloc_json_ct_http_exc_tpl_guarded_hdr_const_and_cors_list() {
        let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
import { validator } from "hono/validator";
import { HTTPException } from "hono/http-exception";

const app = new Hono();

app.use("/multi/*", cors({ origin: ["https://a.example.com", "https://b.example.com"] }));
app.get("/multi/ping", (c) => c.json({ ok: true }));

app.post(
  "/items",
  validator("json", (v, c) => {
    if (!v || typeof v.name !== "string") return c.json({ err: "bad" }, 400);
    return { name: v.name };
  }),
  (c) => c.json(c.req.valid("json")),
);

app.get("/guarded/:id", async (c) => {
  const token = c.req.header("x-api-key");
  if (!token) throw new HTTPException(401, { message: `Missing key for ${c.req.param("id")}` });
  return c.json({ token });
});

export default app;
"#;
        let out = compile_source(src, "r42.ts", &CompileOptions::default()).unwrap();
        // 1. Zero-allocation JSON Content-Type check (no .split(";")[0].trim().toLowerCase())
        assert!(
            out.code.contains("const __JSON_CT_RE = /^\\s*application\\/([\\w.-]+\\+)?json\\s*(?:;|$)/i;")
                && out.code.contains("!__ct0 || !__JSON_CT_RE.test(__ct0)")
                && !out.code.contains("__ct0.split(\";\")"),
            "expected zero-alloc JSON content-type regex check:\n{}",
            out.code
        );
        // 2. HTTPException TemplateLiteral message omits redundant `?? ""`
        assert!(
            out.code.contains("new Response(`Missing key for ")
                && !out.code.contains(") ?? \"\""),
            "expected HTTPException template literal message to omit ?? \"\":\n{}",
            out.code
        );
        // 3. Guarded header const (`if (!token) throw ...`) strips redundant `?? undefined`
        assert!(
            out.code.contains("const token = request.headers.get(\"x-api-key\");")
                && !out.code.contains("?? undefined"),
            "expected guarded header const to strip ?? undefined:\n{}",
            out.code
        );
        // 4. CORS Origin::List preflight emits direct block without `((__co) => ...)` IIFE
        assert!(
            !out.code.contains("((__co) =>"),
            "expected CORS Origin::List preflight to avoid IIFE closure allocation:\n{}",
            out.code
        );
    }

    #[test]
    fn round43_all_params_fast_json_wildcard_radix_deferred_slice_spec_and_hv_hdr() {
        let src = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const app = new Hono();

app.get("/orgs/:org/teams/:team", (c) => c.json(c.req.param()));
app.get("/opt/:a?/:b?", (c) => c.json({ a: c.req.param("a") ?? null, b: c.req.param("b") ?? null }));
app.all("/legacy/*", (c) => c.text("legacy"));
app.get(
  "/vhdr",
  validator("header", (v, c) => {
    if (v["x-role"] !== "editor") return c.text("no", 403);
    return { ok: true };
  }),
  (c) => c.json(c.req.valid("header")),
);

export default app;
"#;
        let out = compile_source(src, "r43.ts", &CompileOptions::default()).unwrap();
        // 1. `c.json(c.req.param())` compiles to Fast-JSON instead of `JSON.stringify`
        assert!(
            out.code.contains("\"{\\\"org\\\":\\\"\" + __pyris_jstr_dec(__s1) + \"\\\",\\\"team\\\":\\\"\" + __pyris_jstr_dec(__s3) + \"\\\"}\"")
                && !out.code.contains("JSON.stringify(({"),
            "expected c.json(c.req.param()) to compile to Fast-JSON:\n{}",
            out.code
        );
        // 2. Pure-wildcard `/legacy/*` uses Radix startsWith + charCodeAt(47) without 1-case switch
        assert!(
            out.code.contains("pathname.startsWith(\"legacy\", 1) && (__plen === 7 || pathname.charCodeAt(7) === 47)"),
            "expected pure-wildcard /legacy/* to emit Radix startsWith:\n{}",
            out.code
        );
        // 3. Chained optional params specialize deferred `__s1` slices without ternary `__e1 === -1 ?`
        assert!(
            out.code.contains("const __s1 = pathname.slice(5);")
                && out.code.contains("const __s1 = pathname.slice(5, __e1);")
                && !out.code.contains("__e1 === -1 ? pathname.slice(5)"),
            "expected deferred __s1 slice to specialize for terminal and child branches:\n{}",
            out.code
        );
        // 4. `hono/validator("header")` strips `?? undefined` in strict literal comparison
        assert!(
            out.code.contains("request.headers.get(\"x-role\") !== \"editor\"")
                && !out.code.contains("?? undefined"),
            "expected hono/validator header strict comparison to strip ?? undefined:\n{}",
            out.code
        );
    }

    #[test]
    fn round44_validator_const_elision_fast_decode_guarded_hdr_and_jsx_head_short_circuit() {
        let src = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const ITEMS = [{ name: "a" }, { name: "b" }];
const app = new Hono();

app.get(
  "/v-multi/:id",
  validator("param", (v) => ({ id: Number(v.id) })),
  validator("header", (v, c) => {
    const role = v["x-role"];
    if (role !== "editor") return c.text("forbidden", 403);
    return { role };
  }),
  (c) => c.json({ param: c.req.valid("param"), header: c.req.valid("header") }),
);

app.get("/list", (c) => c.html(<ul>{ITEMS.map((i) => <li>{i.name}</li>)}</ul>));

export default app;
"#;
        let out = compile_source(src, "r44.tsx", &CompileOptions::default()).unwrap();
        // 1. Single-expression `hono/validator("param")` emits `const __pyris_valid_param = ...;` directly
        assert!(
            out.code.contains("const __pyris_valid_param = ")
                && !out.code.contains("let __pyris_valid_param;"),
            "expected single-expression validator to emit const directly:\n{}",
            out.code
        );
        // 2. `hono/validator("param")` inlines fast `indexOf("%")` decode check
        assert!(
            out.code.contains("(__s1.indexOf(\"%\") === -1 ? __s1 : __pyris_decode(__s1))"),
            "expected validator param to inline fast indexOf(\"%\") decode:\n{}",
            out.code
        );
        // 3. Guarded header `const` in `hono/validator("header")` strips `?? undefined`
        assert!(
            out.code.contains("= request.headers.get(\"x-role\");")
                && !out.code.contains("?? undefined"),
            "expected guarded header const in validator to strip ?? undefined:\n{}",
            out.code
        );
        // 4. Pure JSX `.map()` route hoists `if (__isHead) return new Response(null, __HTML_200);` before loop
        assert!(
            out.code.contains("{ if (__isHead) return new Response(null, __HTML_200); let __m0 ="),
            "expected HEAD short-circuit before pure JSX loop preamble:\n{}",
            out.code
        );
    }

    #[test]
    fn round45_query_val_zero_obj_cors_list_pool_method_first_404_and_zod_fast_decode() {
        let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
import { csrf } from "hono/csrf";
import { validator } from "hono/validator";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const ParamSchema = z.object({ id: z.string() });
const app = new Hono();

app.use("/api/*", cors({ origin: ["https://a.example", "https://b.example"], allowHeaders: ["X-Custom"] }));
app.use("/csrf/*", csrf({ origin: "https://a.example" }));

app.get(
  "/api/search",
  validator("query", (v, c) => {
    const q = v.q;
    if (!q) return c.text("missing", 400);
    return { q, tag: v.tag };
  }),
  (c) => c.json(c.req.valid("query")),
);

app.get(
  "/z/:id",
  zValidator("param", ParamSchema),
  (c) => c.json(c.req.valid("param")),
);

app.post("/csrf/go", (c) => c.text("ok"));

export default app;
"#;
        let out = compile_source(src, "r45.ts", &CompileOptions::default()).unwrap();
        // 1. `hono/validator("query")` uses zero-object-alloc `__pyris_query_val` and tree-shakes `__pyris_query_obj`
        assert!(
            out.code.contains("function __pyris_query_val(")
                && out.code.contains("__pyris_query_val(__url, __queryStart, \"q\")")
                && out.code.contains("__pyris_query_val(__url, __queryStart, \"tag\")")
                && !out.code.contains("function __pyris_query_obj("),
            "expected validator(\"query\") to use __pyris_query_val and tree-shake __pyris_query_obj:\n{}",
            out.code
        );
        // 2. Small `CorsOrigin::List` (<= 4) pre-interns per-origin `__HDR` pools without runtime `new Headers(__HDR_`
        assert!(
            out.code.contains("__co === \"https://a.example\" ? __HDR_")
                && out.code.contains("__co === \"https://b.example\" ? __HDR_")
                && !out.code.contains("new Headers(__HDR_"),
            "expected small CorsOrigin::List to use pre-interned __HDR pool without runtime new Headers:\n{}",
            out.code
        );
        // 3. Scoped 404 CORS OPTIONS and CSRF guards check `method` before pathname prefix
        assert!(
            out.code.contains("if (method === \"OPTIONS\" && (pathname === \"/api\" || pathname.startsWith(\"/api/\")))")
                && out.code.contains("if (method !== \"GET\" && method !== \"HEAD\" && method !== \"OPTIONS\" && (pathname === \"/csrf\" || pathname.startsWith(\"/csrf/\")) &&"),
            "expected scoped 404 CORS OPTIONS and CSRF guards to short-circuit on method first:\n{}",
            out.code
        );
        // 4. `@hono/zod-validator("param")` inlines fast `indexOf("%")` decode check
        assert!(
            out.code.contains("(__s1.indexOf(\"%\") === -1 ? __s1 : __pyris_decode(__s1))"),
            "expected zValidator(\"param\") to inline fast indexOf(\"%\") decode:\n{}",
            out.code
        );
    }

    #[test]
    fn round46_cors_list_omitted_hdrs_pool_zod_const_elision_compound_safe_raw_and_jsx_const_fold() {
        let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const SearchSchema = z.object({ q: z.string() });
const Tag = ({ label }: { label: string }) => {
  const normalized = label.toUpperCase();
  return <span class="tag">{normalized}</span>;
};

const app = new Hono();
app.use("/cors-multi/*", cors({ origin: ["https://a.example", "https://b.example"], allowMethods: ["GET", "POST"] }));
app.get("/cors-multi/data", (c) => c.json({ ok: true }));
app.get("/z/search", zValidator("query", SearchSchema), (c) => c.json(c.req.valid("query")));
app.get("/items/item-:id{[0-9]+}", (c) => c.json({ itemId: Number(c.req.param("id")) }));
app.get("/tag", (c) => c.html(<div><Tag label="aot" /></div>));

export default app;
"#;
        let out = compile_source(src, "r46.tsx", &CompileOptions::default()).unwrap();
        // 1. Omitted `allowHeaders` CORS `Origin::List` (<= 4) pre-interns `__HDR` on `!__rh` fast path
        assert!(
            out.code.contains("if (!__rh) return new Response(null, __co === \"https://a.example\" ? __HDR_"),
            "expected omitted-allowHeaders CorsOrigin::List !__rh fast path to use pre-interned __HDR pool:\n{}",
            out.code
        );
        // 2. `@hono/zod-validator("query")` emits `const __pyris_valid_query = __zv_res0.data;` without `let ...; { ... }`
        assert!(
            out.code.contains("const __pyris_valid_query = __zv_res0.data;")
                && !out.code.contains("let __pyris_valid_query;"),
            "expected zValidator(\"query\") to elide let/block wrapper:\n{}",
            out.code
        );
        // 3. Constrained compound param `/items/item-:id{[0-9]+}` propagates `safe_raw` and skips `__pyris_decode`
        assert!(
            out.code.contains("Number(__cm_1_0[1])")
                && !out.code.contains("__pyris_decode(__cm_1_0[1])"),
            "expected constrained compound param to skip __pyris_decode:\n{}",
            out.code
        );
        // 4. JSX component `const normalized = label.toUpperCase()` folds `"aot"` -> `"AOT"` and elides IIFE
        assert!(
            out.code.contains("\"<div><span class=\\\"tag\\\">AOT</span></div>\"")
                && !out.code.contains("toUpperCase"),
            "expected JSX const ASCII string method to fold into static HTML without IIFE:\n{}",
            out.code
        );
    }

    #[test]
    fn round47_post_codegen_helper_shaking_nf_mw_coalesce_and_jsx_filter_map_guard() {
        let src = r#"
import { Hono } from "hono";

const ITEMS = [{ name: "a", active: true }, { name: "b", active: false }];
const app = new Hono();

app.get("/hello/:name", (c) => c.html(<h1>{c.req.param("name")}</h1>));
app.get("/filtered", (c) => c.html(<ul>{ITEMS.filter((it) => it.active).map((it) => <li>{it.name}</li>)}</ul>));

export default app;
"#;
        let out = compile_source(src, "r47.tsx", &CompileOptions::default()).unwrap();
        // 1. Post-codegen tree-shaking prunes unused `__pyris_decode` when all params use `__pyris_hesc_dec`
        assert!(
            out.code.contains("function __pyris_hesc_dec(")
                && !out.code.contains("function __pyris_decode("),
            "expected unused __pyris_decode to be tree-shaken post-codegen:\n{}",
            out.code
        );
        // 2. `.filter().map()` lowers to `if (pred) __m0 += ...;` instead of `__m0 += (pred ? ... : "");`
        assert!(
            out.code.contains("if (it.active) __m0 += \"<li>\" + __pyris_hchild(it.name) + \"</li>\";")
                && !out.code.contains(": \"\""),
            "expected filtered JSX loop to use branch-guarded append:\n{}",
            out.code
        );

        let src2 = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/onion/*", async (c, next) => { var _u = 1; await next(); c.res.headers.set("x-1", String(_u)); });
app.use("/onion/*", async (c, next) => { var _u = 2; await next(); c.res.headers.set("x-2", String(_u)); });
app.get("/onion/test", (c) => c.text("ok"));
export default app;
"#;
        let out2 = compile_source(src2, "r47_nf.ts", &CompileOptions::default()).unwrap();
        // 3. Consecutive same-path scoped middlewares in 404 fallback coalesce into direct __pyris_compose2 without __nfMws
        assert!(
            !out2.code.contains("__nfMws")
                && out2.code.contains("if (pathname === \"/onion\" || pathname.startsWith(\"/onion/\")) return __pyris_compose2(__h_0, __h_1,"),
            "expected consecutive same-path 404 middlewares to coalesce into __pyris_compose2:\n{}",
            out2.code
        );
    }

    #[test]
    fn round48_zero_context_queries_and_multi_set_cookie_append() {
        let src = r#"
import { Hono } from "hono";
import { setCookie, deleteCookie } from "hono/cookie";

const app = new Hono();

app.get("/tags", (c) => {
  const tags = c.req.queries("tag") ?? [];
  return c.json({ count: tags.length, first: tags[0] ?? "" });
});

app.get("/multi-cookie", (c) => {
  setCookie(c, "a", "1", { path: "/", httpOnly: true });
  setCookie(c, "b", "2", { path: "/" });
  deleteCookie(c, "old", { path: "/" });
  return c.text("ok");
});

app.get("/append-header", (c) => {
  c.header("Set-Cookie", "x=1; Path=/", { append: true });
  c.header("Set-Cookie", "y=2; Path=/", { append: true });
  c.header("X-One", "first");
  c.header("X-One", "second");
  return c.text("done");
});

export default app;
"#;
        let out = compile_source(src, "r48.ts", &CompileOptions::default()).unwrap();
        // 1. All 3 routes should inline with Zero-Context (no `class Context` needed)
        assert!(
            !out.code.contains("class Context"),
            "expected zero-context compilation for queries + multi-set-cookie:\n{}",
            out.code
        );
        // 2. `c.req.queries("tag")` lowers to `__pyris_queries(__url, __queryStart, "tag")`
        assert!(
            out.code.contains("function __pyris_queries(")
                && out.code.contains("__pyris_queries(__url, __queryStart, \"tag\")"),
            "expected __pyris_queries helper and call:\n{}",
            out.code
        );
        // 3. Multiple `set-cookie` headers emit tuple-array `new Headers([[...]])` in `__HDR` pool
        assert!(
            out.code.contains("new Headers([")
                && out.code.contains("[\"set-cookie\", \"a=1; Path=/; HttpOnly\"]")
                && out.code.contains("[\"set-cookie\", \"b=2; Path=/\"]")
                && out.code.contains("[\"set-cookie\", \"old=; Max-Age=0; Path=/\"]"),
            "expected pooled multi-Set-Cookie Headers tuple array:\n{}",
            out.code
        );
        // 4. `c.header("X-One", "second")` overwrites `"first"`, while `{ append: true }` keeps both Set-Cookie pairs
        assert!(
            out.code.contains("[\"set-cookie\", \"x=1; Path=/\"]")
                && out.code.contains("[\"set-cookie\", \"y=2; Path=/\"]")
                && out.code.contains("[\"x-one\", \"second\"]")
                && !out.code.contains("[\"x-one\", \"first\"]"),
            "expected c.header overwrite vs append semantics:\n{}",
            out.code
        );
    }

    #[test]
    fn round49_zero_context_parse_body_query_all_header_all_and_get_cookie_all() {
        let src = r#"
import { Hono } from "hono";
import { getCookie } from "hono/cookie";

const app = new Hono();

app.post("/form", async (c) => {
  const body = await c.req.parseBody();
  return c.json({ user: body.user, role: body.role });
});

app.get("/inspect", (c) => {
  const q = c.req.query();
  const h = c.req.header();
  const ck = getCookie(c);
  return c.json({ q, h, ck });
});

export default app;
"#;
        let out = compile_source(src, "r49.ts", &CompileOptions::default()).unwrap();
        // 1. Entire app compiles Zero-Context (no __PyrisContext / __PyrisRequest) and prunes hono/cookie import
        assert!(
            !out.code.contains("class __PyrisContext")
                && !out.code.contains("class __PyrisRequest")
                && !out.code.contains("hono/cookie"),
            "expected 100% zero-context compilation and cookie import pruning:\n{}",
            out.code
        );
        // 2. `c.req.parseBody()` lowers to `__pyris_parse_body(request)`
        assert!(
            out.code.contains("async function __pyris_parse_body(")
                && out.code.contains("await __pyris_parse_body(request)"),
            "expected __pyris_parse_body helper and call:\n{}",
            out.code
        );
        // 3. `c.req.query()` -> `__pyris_query_all`, `c.req.header()` -> `Object.fromEntries(request.headers)`, `getCookie(c)` -> `__pyris_cookies_obj(request)`
        assert!(
            out.code.contains("function __pyris_query_all(")
                && out.code.contains("__pyris_query_all(__url, __queryStart)")
                && out.code.contains("Object.fromEntries(request.headers)")
                && out.code.contains("function __pyris_cookies_obj(")
                && out.code.contains("__pyris_cookies_obj(request)"),
            "expected zero-context query()/header()/getCookie(c) lowering:\n{}",
            out.code
        );
    }

    #[test]
    fn round50_jsx_local_string_hesc_async_iife_flatten_and_zod_json_const() {
        let src = r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const schema = z.object({ name: z.string() });

async function AsyncCard({ name }: { name: string }) {
  const upper = await Promise.resolve(name.toUpperCase());
  return <div title={upper}>{upper}</div>;
}

function SyncCard({ name }: { name: string }) {
  const tag = `[${name}]`;
  return <span>{tag}</span>;
}

const app = new Hono();
app.get("/async/:name", (c) => c.html(<AsyncCard name={c.req.param("name")} />));
app.get("/sync/:name", (c) => c.html(<SyncCard name={c.req.param("name")} />));
app.post("/users", zValidator("json", schema), (c) => {
  const data = c.req.valid("json");
  return c.json({ ok: true, name: data.name });
});

export default app;
"#;
        let out = compile_source(src, "r50.tsx", &CompileOptions::default()).unwrap();
        // 1. Both sync and async local string `const`s in JSX use `__pyris_hesc` (never `__pyris_hchild`)
        assert!(
            out.code.contains("__pyris_hesc(upper)")
                && out.code.contains("__pyris_hesc(tag)")
                && !out.code.contains("__pyris_hchild("),
            "expected JSX local string consts to emit __pyris_hesc without __pyris_hchild:\n{}",
            out.code
        );
        // 2. Async JSX component flattens nested `(await (async () => { ... })())` into outer async IIFE
        assert!(
            !out.code.contains("(await (async () =>"),
            "expected nested async JSX IIFE to be flattened into outer async handler:\n{}",
            out.code
        );
        // 3. Unique `@hono/zod-validator("json")` emits `const __pyris_valid_json =` without `let __pyris_valid_json; {`
        assert!(
            out.code.contains("const __pyris_valid_json = __zv_res0.data;")
                && !out.code.contains("let __pyris_valid_json;"),
            "expected unique zValidator('json') to elide let+block wrapper:\n{}",
            out.code
        );
    }

    #[test]
    fn round51_sync_jsx_iife_flatten_hv_const_elision_and_basic_auth_unblock() {
        let src = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";
import { basicAuth } from "hono/basic-auth";

function Card({ name }: { name: string }) {
  const label = `User: ${name}`;
  return <section><h1>{label}</h1></section>;
}

const app = new Hono();
app.get("/card/:name", (c) => c.html(<Card name={c.req.param("name")} />));
app.get(
  "/search",
  validator("query", (v, c) => {
    const q = v["q"];
    if (typeof q !== "string" || !q) return c.json({ err: "missing" }, 400);
    return { q: q.trim() };
  }),
  (c) => {
    const { q } = c.req.valid("query");
    return c.json({ q });
  }
);
app.use("/admin/*", basicAuth({ username: "u", password: "p" }));
app.get("/admin/ok", (c) => c.text("ok"));

export default app;
"#;
        let out = compile_source(src, "r51.tsx", &CompileOptions::default()).unwrap();
        // 1. Sync single-return JSX IIFE `(() => { const label = ...; return ...; })()` is flattened directly into the route branch
        assert!(
            out.code.contains("const label = `User:")
                && !out.code.contains("(() => { const label ="),
            "expected sync JSX IIFE to be flattened into route branch:\n{}",
            out.code
        );
        // 2. Unique `hono/validator("query")` emits `const __pyris_valid_query =` without `let __pyris_valid_query; {`
        assert!(
            out.code.contains("const __pyris_valid_query =")
                && !out.code.contains("let __pyris_valid_query;"),
            "expected unique hono/validator to elide let+block wrapper:\n{}",
            out.code
        );
        // 3. `basicAuth` uses indexed `const __ba0` without redundant `{ const __ba = ...; }` inner block
        assert!(
            out.code.contains("const __ba0 = request.headers.get(\"authorization\");")
                && !out.code.contains("{ const __ba ="),
            "expected basicAuth guard to elide redundant inner block:\n{}",
            out.code
        );
    }

    #[test]
    fn round52_chained_optional_dead_branch_zero_ctx_throw_and_err_helper() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();

app.get("/opt/:a?/:b?", (c) =>
  c.json({ a: c.req.param("a") ?? null, b: c.req.param("b") ?? null })
);
app.get("/boom", () => {
  throw new Error("kaboom");
});
app.get("/check/:id", (c) => {
  const id = c.req.param("id");
  if (id === "0") throw new Error("bad id");
  return c.text(id);
});
app.post("/async-a", async (c) => {
  const body = await c.req.text();
  return c.text(body);
});
app.post("/async-b", async (c) => {
  const body = await c.req.text();
  return c.text(body);
});

export default app;
"#;
        let out = compile_source(src, "r52.ts", &CompileOptions::default()).unwrap();
        // 1. Chained unconstrained optional params `/opt/:a?/:b?` emit no dead `{"a":null,"b":"..."}` branch
        assert!(
            out.code.contains("{\\\"a\\\":null,\\\"b\\\":null}")
                && !out.code.contains("{\\\"a\\\":null,\\\"b\\\":\\\"\""),
            "expected chained optional param dead branch to be eliminated:\n{}",
            out.code
        );
        // 2. General terminal and early-return `throw new Error(...)` inline Zero-Context with outer try/catch
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("throw new Error(\"kaboom\");")
                && out.code.contains("if (id === \"0\") throw new Error(\"bad id\");")
                && out.code.contains("try {"),
            "expected general throw statements to inline Zero-Context with try/catch:\n{}",
            out.code
        );
        // 3. Default 500 catch sites share `__ERR_500` and `__pyris_err(err)` instead of repeating `new Response("Internal Server Error", { status: 500 })`
        assert!(
            out.code.contains("const __ERR_500 = { status: 500 };")
                && out.code.contains("const __pyris_err = (err) =>")
                && out.code.matches("return __pyris_err(err);").count() >= 2
                && !out.code.contains("{ status: 500 })"),
            "expected default 500 catch sites to share __pyris_err and __ERR_500:\n{}",
            out.code
        );
    }

    #[test]
    fn round53_hoisted_regexes_and_redundant_paren_elision() {
        let src = r#"
import { Hono } from "hono";
import { basicAuth } from "hono/basic-auth";
import { csrf } from "hono/csrf";
import { validator } from "hono/validator";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const userSchema = z.object({ name: z.string() });
const app = new Hono();

app.use("/admin/*", basicAuth({ username: "u", password: "p" }));
app.get("/admin/a", (c) => c.text("a"));
app.use("/csrf/*", csrf({ origin: "https://trusted.example" }));
app.post("/csrf/go", (c) => c.json({ ok: true }));
app.post("/z", zValidator("json", userSchema), (c) => {
  const data = c.req.valid("json");
  return c.json({ user: data });
});
app.get(
  "/p/:id",
  validator("param", (v) => ({ id: Number(v.id) })),
  (c) => {
    const p = c.req.valid("param");
    return c.json({ id: p.id });
  }
);

export default app;
"#;
        let out = compile_source(src, "r53.ts", &CompileOptions::default()).unwrap();
        // 1. Hoisted regex constants (__JSON_CT_RE, __BASIC_AUTH_RE, __CSRF_CT_RE)
        assert!(
            out.code.contains("const __JSON_CT_RE =")
                && out.code.contains("__JSON_CT_RE.test(")
                && out.code.contains("const __BASIC_AUTH_RE =")
                && out.code.contains("__BASIC_AUTH_RE.test(")
                && out.code.contains("const __CSRF_CT_RE =")
                && out.code.contains("__CSRF_CT_RE.test("),
            "expected __JSON_CT_RE, __BASIC_AUTH_RE, and __CSRF_CT_RE to be hoisted:\n{}",
            out.code
        );
        // 2. Elide redundant parens in __pyris_jkv and Zod schema.safeParseAsync
        assert!(
            out.code.contains("await userSchema.safeParseAsync(")
                && !out.code.contains("await (userSchema).safeParseAsync(")
                && out.code.contains("__pyris_jkv(\"\\\"user\\\":\", data, \"\")")
                && !out.code.contains("__pyris_jkv(\"\\\"user\\\":\", (data), \"\")"),
            "expected redundant parens elided in safeParseAsync and __pyris_jkv:\n{}",
            out.code
        );
        // 3. Elide redundant outer parens on hono/validator object return_expr
        assert!(
            out.code.contains("const __pyris_valid_param = { id:")
                && !out.code.contains("const __pyris_valid_param = ({ id:"),
            "expected hono/validator object return_expr parens elided:\n{}",
            out.code
        );
    }

    #[test]
    fn round54_mixed_ctx_err_helper_jsx_spread_alias_and_hmap_parens() {
        let src = r#"
import { Hono } from "hono";
import { html } from "hono/html";

const Badge = ({ status, label = "ok" }: { status?: string; label?: string }) => {
  if (!status) return "";
  return <span>{status}:{label}</span>;
};

const TAGS = [{ name: "a" }];
const app = new Hono();

// Forces __PyrisContext (c.req.routePath) while app.onError is NOT registered
app.get("/ctx", (c) => c.text(c.req.routePath));
app.post("/async", async (c) => {
  const t = await c.req.text();
  return c.text(t);
});
app.get("/badge", (c) => {
  const props = { status: c.req.query("s") ?? "", label: c.req.query("l") };
  return c.html(<Badge {...props} />);
});
app.get("/tpl/:slug", (c) => {
  const slug = c.req.param("slug");
  return c.html(html`<article><h1>${slug}</h1><ul>${TAGS.map((t) => html`<li>${t.name}</li>`)}</ul></article>`);
});

export default app;
"#;
        let out = compile_source(src, "r54.tsx", &CompileOptions::default()).unwrap();
        // 1. Mixed-context app without custom onError uses __pyris_err(err) instead of allocating new __PyrisContext in catch
        assert!(
            out.code.contains("const __pyris_err = (err) =>")
                && out.code.matches("return __pyris_err(err);").count() >= 2
                && !out.code.contains("__pyris_on_error(err, new __PyrisContext("),
            "expected mixed-context default error catches to use __pyris_err(err):\n{}",
            out.code
        );
        // 2. JSX spread `<Badge {...props} />` reuses `props` directly without `const __sp0_0 = (props);`
        assert!(
            out.code.contains("const status = props?.[\"status\"];")
                && !out.code.contains("const __sp0_0 = (props);"),
            "expected simple spread identifier to skip __sp0_0 alias:\n{}",
            out.code
        );
        // 3. Inlined __pyris_hmap loop strips redundant `(__m0)` parens
        assert!(
            out.code.contains("+ __m0 +") && !out.code.contains("+ (__m0) +"),
            "expected inlined __pyris_hmap loop to strip redundant (__m0) parens:\n{}",
            out.code
        );
    }

    #[test]
    fn round55_zero_context_queries_all_and_req_id_re() {
        let src = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";

const app = new Hono();
app.use("*", requestId());

app.get("/q", (c) => c.json(c.req.queries()));
app.get("/id", (c) => c.text(c.get("requestId")));

export default app;
"#;
        let out = compile_source(src, "r55.ts", &CompileOptions::default()).unwrap();
        // 1. 0-arg c.req.queries() inlines to __pyris_queries_all(__url, __queryStart) with Zero-Context
        assert!(
            out.code.contains("function __pyris_queries_all(url, qs)")
                && out.code.contains("__pyris_queries_all(__url, __queryStart)")
                && !out.code.contains("class __PyrisContext"),
            "expected 0-arg c.req.queries() to inline with __pyris_queries_all and zero-context:\n{}",
            out.code
        );
        // 2. requestId() hoists __REQ_ID_RE instead of repeating inline regex literal
        assert!(
            out.code.contains("const __REQ_ID_RE = /[^\\w\\-=]/;")
                && out.code.contains("__REQ_ID_RE.test(__pyris_req_id)")
                && !out.code.contains("/[^\\w\\-=]/.test("),
            "expected requestId() to use hoisted __REQ_ID_RE:\n{}",
            out.code
        );
    }

    #[test]
    fn round56_header_pool_reuse_base_factor_hv_alias_and_jsx_parens() {
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { validator } from "hono/validator";

const Badge = ({ status, label = "ok" }: { status?: string; label?: string }) => {
  if (!status) return "";
  return <span>{status}:{label}</span>;
};

const TAGS = [{ name: "a" }];
const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("*", secureHeaders());

app.get("/a", (c) => c.json({ ok: true }));
app.get("/b", (c) => c.json({ err: "bad" }, 400));
app.get("/c", (c) => c.text("hi"));
app.get("/d", (c) => c.html(<ul>{TAGS.map((t, idx) => <li data-idx={idx}>{t.name}</li>)}</ul>));
app.get("/e", (c) => {
  const props = { status: c.req.query("s") ?? "", label: c.req.query("l") };
  return c.html(<Badge {...props} />);
});
app.post(
  "/v",
  validator("json", (value, c) => {
    const body = value as { title?: string };
    if (typeof body.title !== "string") return c.json({ error: "bad" }, 422);
    return { title: body.title };
  }),
  (c) => c.json({ saved: c.req.valid("json").title }, 201),
);

export default app;
"#;
        let out = compile_source(src, "r56.tsx", &CompileOptions::default()).unwrap();
        // 1. Common secureHeaders + poweredBy pairs factored into __HB_0 and identical Headers reused via .headers
        assert!(
            out.code.contains("const __HB_0 = {")
                && out.code.contains("new Headers({ ...__HB_0,")
                && out.code.contains(".headers }"),
            "expected __HB_0 base header factoring and .headers reuse:\n{}",
            out.code
        );
        // 2. hono/validator `const body = value as ...;` elides redundant `__pyris_hv0_body = __pyris_hv0_value`
        assert!(
            !out.code.contains("__pyris_hv0_body = __pyris_hv0_value"),
            "expected validator TS alias to be elided:\n{}",
            out.code
        );
        // 3. JSX AOT elides redundant parens on atomic attribute expr `idx` and default `("ok")`
        assert!(
            out.code.contains("`<li data-idx=\"${idx}\">${__pyris_hchild(t.name)}</li>`")
                && !out.code.contains("+ (idx) +")
                && out.code.contains(": \"ok\";")
                && !out.code.contains(": (\"ok\");"),
            "expected JSX AOT to elide redundant parens on atomic exprs:\n{}",
            out.code
        );
    }

    #[test]
    fn round57_ctx_ctor_inline_custom_err_hoist_and_header_parens() {
        let src = r#"
import { Hono } from "hono";
import { jwt } from "hono/jwt";

const app = new Hono();
app.use("/logged/*", jwt({ secret: "s", alg: "RS256" }));
app.onError((err, c) => c.json({ error: err.message }, 500));

app.get("/logged/ping", (c) => c.text(c.req.routePath));
app.get("/logged/items/:id", (c) => c.json({ id: c.req.param("id"), rp: c.req.routePath }));
app.post("/echo", async (c) => {
  const body = await c.req.text();
  return c.json({ token: c.req.header("x-token"), body });
});

export default app;
"#;
        let out = compile_source(src, "r57.ts", &CompileOptions::default()).unwrap();
        // 1. __PyrisContext passes routePath & params directly in constructor, eliding `c._routePath =` / `c._p =`
        assert!(
            out.code.contains("new __PyrisContext(request, pathname, env, executionCtx, \"/logged/ping\")")
                && out.code.contains("new __PyrisContext(request, pathname, env, executionCtx, \"/logged/items/:id\", { \"id\": __s2 })")
                && !out.code.contains("c._routePath =")
                && !out.code.contains("c._p ="),
            "expected __PyrisContext constructor inlining for routePath & params:\n{}",
            out.code
        );
        // 2. Custom Zero-Context onError used at 2+ catch sites is hoisted into `const __pyris_err = (err) => ...`
        assert!(
            out.code.contains("const __pyris_err = (err) => new Response(")
                && out.code.matches("return __pyris_err(err);").count() >= 2,
            "expected custom Zero-Context onError to hoist into __pyris_err:\n{}",
            out.code
        );
        // 3. Standalone `(request.headers.get("x-token") ?? undefined)` strips redundant outer parens inside __pyris_jkv_t
        assert!(
            out.code.contains("__pyris_jkv_t(\"\\\"token\\\":\", request.headers.get(\"x-token\") ?? undefined)")
                && !out.code.contains("(request.headers.get(\"x-token\") ?? undefined)"),
            "expected standalone header coalesce arg to strip outer parens:\n{}",
            out.code
        );
    }

    #[test]
    fn round58_all_optional_fast_json_jcat_decode_double_parens_and_jsx_cond_parens() {
        let src = r#"
import { Hono } from "hono";

const Panel = ({ title, role }: { title: string; role: string }) => (
  <section>
    <h2>{title.toUpperCase()}</h2>
    {role === "admin" ? <span>ADMIN</span> : <p>no</p>}
  </section>
);

const app = new Hono();
app.get("/search", (c) => c.json({ q: c.req.query("q"), tag: c.req.query("tag") }));
app.get("/panel/:title/:role", (c) =>
  c.html(<Panel title={c.req.param("title")} role={c.req.param("role")} />)
);

export default app;
"#;
        let out = compile_source(src, "r58.tsx", &CompileOptions::default()).unwrap();
        // 1. All-optional JSON object compiles via __pyris_jcat + __pyris_jkv without JSON.stringify({ ... })
        assert!(
            out.code.contains("function __pyris_jcat(a, b)")
                && out.code.contains("__pyris_jcat(__pyris_jkv(")
                && !out.code.contains("JSON.stringify({"),
            "expected all-optional JSON object to compile with __pyris_jcat:\n{}",
            out.code
        );
        // 2. No double-wrapped `((__sN.indexOf("%") === -1 ? ...))` around fast decode
        assert!(
            out.code.contains("__pyris_hesc((__s1.indexOf(\"%\") === -1 ? __s1 : __pyris_decode(__s1)).toUpperCase())")
                && !out.code.contains("((__s1.indexOf(\"%\") === -1 ? __s1 : __pyris_decode(__s1)))"),
            "expected double parens around fast decode to be elided:\n{}",
            out.code
        );
        // 3. Conditional JSX static string branches omit redundant `("...")` parens
        assert!(
            out.code.contains("? \"<span>ADMIN</span>\" : \"<p>no</p>\"")
                && !out.code.contains(": (\"<p>no</p>\")"),
            "expected JSX conditional string branches to omit redundant parens:\n{}",
            out.code
        );
    }

    #[test]
    fn round59_single_ctx_inline_static_fallthrough_tpl_decode_and_jsx_parens() {
        let src = r#"
import { Hono } from "hono";
import { streamText } from "hono/streaming";

const items = [{ name: "a", active: true }];
const app = new Hono();

app.get("/stream", (c) => streamText(c, async (s) => { await s.write(c.req.path); }));
app.on("GET", ["/health", "/healthz", "/readyz"], (c) => c.text("ok"));
app.get("/slug/:id", (c) => c.text(`slug-${c.req.param("id")}`));
app.get("/panel/:role", (c) => {
  const role = c.req.param("role");
  return c.html(
    <section>
      {role === "admin" ? <b>yes</b> : <p>no</p>}
      <ul>{items.filter((x) => x.active).map((it) => <li>{it.name}</li>)}</ul>
    </section>
  );
});

export default app;
"#;
        let out = compile_source(src, "r59.tsx", &CompileOptions::default()).unwrap();
        // 1. __pyris_single(fn, c, isHead) inlines new __PyrisContext without `{ const c = ...; }`
        assert!(
            out.code.contains("function __pyris_single(fn, c, isHead)")
                && out.code.contains("return __pyris_single(__h_0, new __PyrisContext(")
                && !out.code.contains("{ const c = new __PyrisContext("),
            "expected __pyris_single to take handler fn and inline __PyrisContext:\n{}",
            out.code
        );
        // 2. Identical static switch cases share a single body via fallthrough
        assert!(
            out.code.contains("case \"/health\":\n")
                && out.code.contains("case \"/healthz\":\n")
                && out.code.contains("case \"/readyz\": return __isHead ? new Response(null) : new Response(\"ok\");"),
            "expected identical static routes to merge via switch fallthrough:\n{}",
            out.code
        );
        // 3. Fast decode inside template literal `${...}` omits redundant outer parens
        assert!(
            out.code.contains("`slug-${__s1.indexOf(\"%\") === -1 ? __s1 : __pyris_decode(__s1)}`"),
            "expected template literal fast decode to omit redundant parens:\n{}",
            out.code
        );
        // 4. JSX `.filter().map()` identifier and Conditional comparison omit redundant parens
        assert!(
            out.code.contains("if (it.active)")
                && out.code.contains("=== \"admin\" ? \"<b>yes</b>\" : \"<p>no</p>\"")
                && !out.code.contains("((("),
            "expected JSX filter ident and conditional comparison to omit redundant parens:\n{}",
            out.code
        );
    }

    #[test]
    fn round60_decode_rhs_parens_typeof_guard_narrowing_and_fast_json_methods() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/kv/:key", (c) => {
  const key = c.req.param("key");
  return c.json({
    short: key.slice(0, 4),
    isAdmin: key.startsWith("admin_"),
    ts: Date.now(),
  });
});

app.post("/echo", async (c) => {
  const { name } = await c.req.json();
  if (typeof name !== "string" || name.length === 0) return c.json({ error: "bad" }, 400);
  return c.json({ saved: name.trim(), len: name.length });
});

export default app;
"#;
        let out = compile_source(src, "r60.ts", &CompileOptions::default()).unwrap();
        // 1. Standalone `const key = __s1.indexOf("%") === -1 ? __s1 : __pyris_decode(__s1);` omits outer parens
        assert!(
            out.code.contains("const key = __s1.indexOf(\"%\") === -1 ? __s1 : __pyris_decode(__s1);"),
            "expected fast decode on const RHS to omit redundant parens:\n{}",
            out.code
        );
        // 2. `.slice()` -> __pyris_jstr, `.startsWith()` & `Date.now()` -> direct concat without parens or __pyris_jkv
        assert!(
            out.code.contains("__pyris_jstr(key.slice(0, 4))")
                && out.code.contains("+ key.startsWith(\"admin_\") +")
                && out.code.contains("+ Date.now() +")
                && !out.code.contains("__pyris_jkv"),
            "expected .slice/.startsWith/Date.now to compile directly in Fast JSON without __pyris_jkv or extra parens:\n{}",
            out.code
        );
        // 3. `if (typeof name !== "string" || ...)` narrows `name` to known string -> __pyris_jstr(name.trim()) & direct name.length
        assert!(
            out.code.contains("__pyris_jstr(name.trim())")
                && out.code.contains("+ name.length +"),
            "expected typeof string guard narrowing to emit __pyris_jstr and direct .length:\n{}",
            out.code
        );
    }

    #[test]
    fn round61_zero_context_route_meta_and_hybrid_dync_reuse() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/meta/static", (c) =>
  c.json({
    routePath: c.req.routePath,
    matchedCount: c.req.matchedRoutes.length,
  })
);
app.get("/meta/orgs/:org/repos/:repo", (c) =>
  c.json({
    routePath: c.req.routePath,
    org: c.req.param("org"),
    repo: c.req.param("repo"),
  })
);

export default app;
"#;
        let out = compile_source(src, "r61_meta.ts", &CompileOptions::default()).unwrap();
        // 1. Both static and dynamic c.req.routePath / c.req.matchedRoutes.length inline Zero-Context and prune __PyrisContext!
        assert!(
            !out.code.contains("class __PyrisContext")
                && out.code.contains(r#"new Response("{\"routePath\":\"/meta/static\",\"matchedCount\":1}", __JSON_200)"#)
                && out.code.contains(r#"__PYRIS_JDEC_RE.test(pathname) ? "{\"routePath\":\"/meta/orgs/:org/repos/:repo\",\"org\":\"" + __pyris_jstr_dec(__s2) + "\",\"repo\":\"" + __pyris_jstr_dec(__s4) + "\"}" : `{"routePath":"/meta/orgs/:org/repos/:repo","org":"${__s2}","repo":"${__s4}"}`"#),
            "expected c.req.routePath and matchedRoutes.length to inline Zero-Context:\n{}",
            out.code
        );

        let hybrid_src = r#"
import { Hono } from "hono";

const names = ["a", "b"];
const app = new Hono();
app.use("*", async (c, next) => {
  await next();
  c.header("x-h", "1");
});
app.notFound((c) => c.text("nope", 404));
for (const n of names) {
  app.get("/dyn/" + n, (c) => c.text(n));
}

export default app;
"#;
        let hout = compile_source(hybrid_src, "r61_hybrid.ts", &CompileOptions::default()).unwrap();
        // 2. Hybrid fallback reuses __dynC and interned __CH_0 instead of allocating a second __PyrisContext or [__h_0]
        assert!(
            hout.code.contains("__pyris_dyn.dispatch(method, pathname, __dynC, false, __CH_0)")
                && hout.code.contains("return __pyris_compose_head(__CH_0, __dynC);")
                && hout.code.matches("new __PyrisContext(").count() == 1,
            "expected hybrid fallback to reuse __dynC and __CH_0:\n{}",
            hout.code
        );
    }

    #[test]
    fn round62_regex_scanners_and_single_clone_dynamic_headers() {
        let src = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.use("/trace/*", requestId());

app.get("/trace/:id{[0-9]+}", (c) => {
  const tag = c.req.header("x-tag") ?? "none";
  return c.json({ id: c.req.param("id"), reqId: c.get("requestId"), tag });
});
app.get("/users/:name", (c) => c.html(<h1>{c.req.param("name")}</h1>));

export default app;
"#;
        let out = compile_source(src, "r62.tsx", &CompileOptions::default()).unwrap();
        // 1. Regex-accelerated string scanners and char-class helper
        assert!(
            out.code.contains("const __PYRIS_JSTR_RE = ")
                && out.code.contains("const __PYRIS_HESC_RE = ")
                && out.code.contains("const __PYRIS_HDEC_RE = ")
                && out.code.contains("const __PYRIS_DIGITS_RE = ")
                && out.code.contains("s.search(__PYRIS_HESC_RE)"),
            "expected regex-accelerated runtime helpers:\n{}",
            out.code
        );
        // 2. Single-clone dynamic header mutation via Response.headers.set (no new Headers(__HDR_N.headers))
        assert!(
            out.code.contains("__r.headers.set(\"x-request-id\", __pyris_req_id)")
                && !out.code.contains("new Headers(__HDR_"),
            "expected single-clone Response.headers.set without new Headers(__HDR_N.headers):\n{}",
            out.code
        );
    }

    #[test]
    fn round63_jsx_template_literals_and_multi_param_pathname_fast_path() {
        let src = r#"
import { Hono } from "hono";

const ITEMS = [{ name: "a", active: true }];
const app = new Hono();

app.get("/orgs/:org/repos/:repo/issues/:num", (c) =>
  c.json({
    org: c.req.param("org"),
    repo: c.req.param("repo"),
    num: c.req.param("num"),
  })
);
app.get("/list", (c) =>
  c.html(
    <ul class="items">
      {ITEMS.map((item, idx) => (
        <li data-idx={idx} class={item.active ? "on" : "off"}>
          <strong>{item.name}</strong>
        </li>
      ))}
    </ul>
  )
);

export default app;
"#;
        let out = compile_source(src, "r63.tsx", &CompileOptions::default()).unwrap();
        // 1. Multi-param Fast JSON guards pathname once via __PYRIS_JDEC_RE.test(pathname) and emits a template literal fast path
        assert!(
            out.code.contains(r#"__PYRIS_JDEC_RE.test(pathname) ? "{\"org\":\"" + __pyris_jstr_dec(__s1) + "\",\"repo\":\"" + __pyris_jstr_dec(__s3) + "\",\"num\":\"" + __pyris_jstr_dec(__s5) + "\"}" : `{"org":"${__s1}","repo":"${__s3}","num":"${__s5}"}`"#),
            "expected multi-param pathname fast-path guard with template literal:\n{}",
            out.code
        );
        // 2. Multi-interpolation JSX .map() body emits a single template literal without escaped quotes
        assert!(
            out.code.contains(r#"__m0 += `<li data-idx="${idx}" class="${item.active ? "on" : "off"}"><strong>${__pyris_hchild(item.name)}</strong></li>`;"#),
            "expected JSX .map() body to emit a template literal:\n{}",
            out.code
        );
    }

    #[test]
    fn round64_charcode_trie_jump_table_and_switch_hesc_slow() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();
app.get("/animals/:type?", (c) => c.text(c.req.param("type") ?? "all"));
app.get("/orgs/:org/repos/:repo", (c) => c.json({ org: c.req.param("org"), repo: c.req.param("repo") }));
app.get("/posts/:id{[0-9]+}", (c) => c.text(c.req.param("id")));
app.get("/static/*", (c) => c.text(c.req.path));
app.get("/users/:name", (c) => c.html(<h1>{c.req.param("name")}</h1>));

export default app;
"#;
        let out = compile_source(src, "r64.tsx", &CompileOptions::default()).unwrap();
        // 1. Distinct-first-byte static children at depth 0 emit O(1) charCodeAt(1) jump table without pathname.slice(1, __e0)
        assert!(
            out.code.contains("switch (pathname.charCodeAt(1))")
                && out.code.contains("case 97:")
                && out.code.contains("case 117:")
                && !out.code.contains("const __s0 ="),
            "expected charCodeAt(1) jump table without __s0 slice:\n{}",
            out.code
        );
        // 2. __pyris_hesc_slow uses switch(s.charCodeAt(i)) and __pyris_hesc_dec searches directly
        assert!(
            out.code.contains("switch (s.charCodeAt(i))")
                && out.code.contains("const i = s.search(__PYRIS_HESC_RE);"),
            "expected switch-based __pyris_hesc_slow and direct __pyris_hesc_dec search:\n{}",
            out.code
        );
    }

    #[test]
    fn round65_indexof_query_and_cookie_jump_ahead() {
        let src = r#"
import { Hono } from "hono";
import { getCookie } from "hono/cookie";

const app = new Hono();
app.get("/search", (c) => c.json({ q: c.req.query("q"), tags: c.req.queries("tag") }));
app.get("/me", (c) => c.json({ sid: getCookie(c, "sid") }));

export default app;
"#;
        let out = compile_source(src, "r65.ts", &CompileOptions::default()).unwrap();
        // 1. Shared __PYRIS_QDEC_RE and indexOf(key, qs + 1) jump-ahead in __pyris_query / __pyris_queries
        assert!(
            out.code.contains("const __PYRIS_QDEC_RE = /[+%]/;")
                && out.code.contains("let idx = url.indexOf(key, qs + 1);")
                && out.code.contains("if (!__PYRIS_QDEC_RE.test(raw)) return raw;"),
            "expected __PYRIS_QDEC_RE and indexOf jump-ahead in query helpers:\n{}",
            out.code
        );
        // 2. indexOf(name) jump-ahead in __pyris_get_cookie
        assert!(
            out.code.contains("let idx = header.indexOf(name);")
                && out.code.contains("if (b < 0 || header.charCodeAt(b) === 59)"),
            "expected indexOf(name) jump-ahead in __pyris_get_cookie:\n{}",
            out.code
        );
    }

    #[test]
    fn round66_disjoint_404_mw_fusion_import_pruning_and_single_nf_fast_path() {
        let src = r#"
import { Hono } from "hono";
import { csrf } from "hono/csrf";
import { jwt } from "hono/jwt";

const app = new Hono();
app.use("/csrf/*", csrf({ origin: "https://trusted.example" }));
app.use("/etag/*", jwt({ secret: "s", alg: "RS256" }));
app.post("/csrf/submit", (c) => c.json({ ok: true }));
app.get("/etag/hello", (c) => c.text("hello"));

export default app;
"#;
        let out = compile_source(src, "r66.ts", &CompileOptions::default()).unwrap();
        // 1. Disjoint /csrf/* middleware is fused on 404 even though /etag/* is unfused,
        //    so `import { csrf } from "hono/csrf"` is completely pruned.
        assert!(
            !out.code.contains("hono/csrf")
                && out.code.contains("if (pathname === \"/csrf\" || pathname.startsWith(\"/csrf/\"))"),
            "expected disjoint /csrf/* 404 fusion and hono/csrf import pruning:\n{}",
            out.code
        );
        // 2. Single remaining unfused scoped middleware (/etag/*) uses __pyris_compose2(..., __pyris_not_found, ...)
        //    without __nfMws array or __pyris_compose_head.
        assert!(
            out.code.contains("if (pathname === \"/etag\" || pathname.startsWith(\"/etag/\")) return __pyris_compose2(")
                && out.code.contains(", __pyris_not_found,")
                && !out.code.contains("__nfMws")
                && !out.code.contains("__pyris_compose_head"),
            "expected single remaining scoped 404 mw to use __pyris_compose2 without __nfMws/compose_head:\n{}",
            out.code
        );
    }

    #[test]
    fn round67_connected_guard_setvar_404_fusion_and_single_unfused_chain_elision() {
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { jwt } from "hono/jwt";
import { HTTPException } from "hono/http-exception";

const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("/etag/*", jwt({ secret: "s", alg: "RS256" }));
app.use("/ctx/*", async (c, next) => {
  c.set("role", "member");
  await next();
});
app.use("/ctx/admin/*", async (c, next) => {
  c.set("role", "admin");
  await next();
});
app.use("/guard/*", async (c, next) => {
  const key = c.req.header("x-api-key");
  if (key !== "secret") return c.json({ error: "unauth" }, 401);
  await next();
});
app.use("/guard/admin/*", async (c, next) => {
  const role = c.req.header("x-role");
  if (role !== "root") throw new HTTPException(403, { message: "Forbidden" });
  await next();
});
app.get("/etag/hi", (c) => c.text("hi"));
app.get("/ctx/admin/me", (c) => c.json({ role: c.get("role") }));
app.get("/guard/admin/stats", (c) => c.json({ ok: true }));

export default app;
"#;
        let out = compile_source(src, "r67.ts", &CompileOptions::default()).unwrap();
        // 1. Overlapping /ctx/* + /ctx/admin/* (SetVar-only) and /guard/* + /guard/admin/* (sync guards)
        //    are fused on 404, pruning HTTPException import and emitting no __nfMws array.
        assert!(
            !out.code.contains("hono/http-exception")
                && !out.code.contains("__nfMws")
                && out.code.contains("if (pathname === \"/guard\" || pathname.startsWith(\"/guard/\"))")
                && out.code.contains("if (pathname === \"/guard/admin\" || pathname.startsWith(\"/guard/admin/\"))")
                && out.code.contains("if (pathname === \"/etag\" || pathname.startsWith(\"/etag/\")) return __pyris_compose2(__h_0, __h_1,"),
            "expected connected guard/SetVar 404 fusion, HTTPException pruning, and __pyris_compose2 single-unfused dispatch:\n{}",
            out.code
        );
    }

    #[test]
    fn round68_nested_prefix_chain_header_and_guard_404_fusion() {
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { jwt } from "hono/jwt";
import { HTTPException } from "hono/http-exception";

const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("/etag/*", jwt({ secret: "s", alg: "RS256" }));
app.use("/ctx/*", async (c, next) => {
  c.set("role", "member");
  c.header("X-Ctx-Fused", "yes");
  await next();
});
app.use("/ctx/admin/*", async (c, next) => {
  c.set("role", "admin");
  await next();
});
app.use("/guard/*", async (c, next) => {
  c.header("X-Guard-Pre", "checked");
  const key = c.req.header("x-api-key");
  if (key !== "secret") return c.json({ error: "unauth" }, 401);
  await next();
  c.header("X-Guard-Post", "after");
});
app.use("/guard/admin/*", async (c, next) => {
  const role = c.req.header("x-role");
  if (role !== "root") throw new HTTPException(403, { message: "Forbidden" });
  c.header("X-Admin-Post", "1");
  await next();
});
app.get("/etag/hi", (c) => c.text("hi"));
app.get("/ctx/admin/me", (c) => c.json({ role: c.get("role") }));
app.get("/guard/admin/stats", (c) => c.json({ ok: true }));

export default app;
"#;
        let out = compile_source(src, "r68.ts", &CompileOptions::default()).unwrap();
        // 1. Nested prefix chains with static headers (/ctx/* -> /ctx/admin/* and
        //    /guard/* -> /guard/admin/*) fuse on 404, pruning HTTPException and __nfMws.
        assert!(
            !out.code.contains("hono/http-exception")
                && !out.code.contains("__nfMws")
                && out.code.contains("if (pathname === \"/ctx\" || pathname.startsWith(\"/ctx/\")) return new Response(\"404 Not Found\", __HDR_")
                && out.code.contains("if (pathname === \"/guard\" || pathname.startsWith(\"/guard/\")) {")
                && out.code.contains("if (pathname === \"/guard/admin\" || pathname.startsWith(\"/guard/admin/\")) {")
                && out.code.contains("x-admin-post")
                && out.code.contains("if (pathname === \"/etag\" || pathname.startsWith(\"/etag/\")) return __pyris_compose2(__h_0, __h_1,"),
            "expected nested prefix-chain static-header + guard 404 fusion:\n{}",
            out.code
        );
    }

    #[test]
    fn round69_disjoint_unfused_404_fast_path_and_pre_header_throw_parity() {
        let src = r#"
import { Hono } from "hono";
import { prettyJSON } from "hono/pretty-json";
import { jwt } from "hono/jwt";
import { compress } from "hono/compress";
import { bearerAuth } from "hono/bearer-auth";
import { HTTPException } from "hono/http-exception";

const app = new Hono();
app.use("/logged/*", prettyJSON({ space: Number("2") }));
app.use("/timed/*", jwt({ secret: "s", alg: "RS256" }));
app.use("/compressed/*", compress({ contentTypeFilter: () => true }));
app.use("/pre-throw/*", async (c, next) => {
  c.header("X-Outer-Pre", "1");
  await next();
  c.header("X-Outer-Post", "2");
});
app.use("/pre-throw/exc/*", async (c, next) => {
  if (!c.req.header("x-ok")) throw new HTTPException(403, { message: "Denied" });
  await next();
});
app.use("/pre-bearer/*", async (c, next) => {
  c.header("X-Outer-Pre", "1");
  await next();
  c.header("X-Outer-Post", "2");
});
app.use("/pre-bearer/api/*", bearerAuth({ token: "tok" }));
app.get("/logged/a", (c) => c.text("a"));
app.get("/timed/b", (c) => c.text("b"));
app.get("/compressed/c", (c) => c.text("c"));
app.get("/pre-throw/exc/x", (c) => c.text("ok"));
app.get("/pre-bearer/api/y", (c) => c.text("ok"));

export default app;
"#;
        let out = compile_source(src, "r69.ts", &CompileOptions::default()).unwrap();
        // 1. Pairwise-disjoint unfused scoped middlewares (/logged/*, /timed/*, /compressed/*)
        //    use direct early-return __pyris_compose2(..., __pyris_not_found, ...) without __nfMws or __pyris_compose_head.
        assert!(
            !out.code.contains("__nfMws")
                && !out.code.contains("function __pyris_compose_head")
                && out.code.contains("if (pathname === \"/logged\" || pathname.startsWith(\"/logged/\")) return __pyris_compose2(__h_0, __pyris_not_found,")
                && out.code.contains("if (pathname === \"/timed\" || pathname.startsWith(\"/timed/\")) return __pyris_compose2(__h_1, __pyris_not_found,")
                && out.code.contains("if (pathname === \"/compressed\" || pathname.startsWith(\"/compressed/\")) return __pyris_compose2(__h_2, __pyris_not_found,"),
            "expected pairwise-disjoint unfused 404 fast path without __nfMws / __pyris_compose_head:\n{}",
            out.code
        );
        // 2. Outer pre header (x-outer-pre) is preserved on both HTTPException (403, without spurious content-type)
        //    and bearerAuth (401) to match Hono v5 parity.
        assert!(
            out.code.contains("const __HDR_1 = { status: 200, headers: new Headers({ \"content-type\": \"text/plain; charset=UTF-8\", \"x-outer-post\": \"2\", \"x-outer-pre\": \"1\" }) };")
                && out.code.contains("const __HDR_2 = { status: 403, headers: new Headers({ \"x-outer-post\": \"2\", \"x-outer-pre\": \"1\" }) };"),
            "expected x-outer-pre preserved on 403 HTTPException:\n{}",
            out.code
        );
        assert!(
            out.code.contains("\"www-authenticate\": \"Bearer realm=\\\"\\\"\", \"x-outer-post\": \"2\", \"x-outer-pre\": \"1\""),
            "expected x-outer-pre preserved on 401 bearerAuth:\n{}",
            out.code
        );
    }

    #[test]
    fn round70_coalesced_disjoint_and_nested_chain_unfused_404_fast_path() {
        // 1. Nested prefix chain of unfused middlewares (/api/* -> /api/users/*) eliminates __nfMws
        //    and emits nested if + direct __pyris_compose2 / __pyris_single.
        let src_nested = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/api/*", async (c, next) => { var _u = 1; await next(); c.res.headers.set("x-api", String(_u)); });
app.use("/api/users/*", async (c, next) => { var _u = 1; await next(); c.res.headers.set("x-users", String(_u)); });
app.get("/api/users/me", (c) => c.text("me"));
export default app;
"#;
        let out_nested = compile_source(src_nested, "r70_nested.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_nested.code.contains("__nfMws")
                && out_nested.code.contains("if (pathname === \"/api\" || pathname.startsWith(\"/api/\")) { if (pathname === \"/api/users\" || pathname.startsWith(\"/api/users/\")) return __pyris_compose2(__h_0, __h_1,")
                && out_nested.code.contains("return __pyris_compose2(__h_0, __pyris_not_found,"),
            "expected nested prefix-chain unfused 404 fast path without __nfMws:\n{}",
            out_nested.code
        );

        // 2. Non-static global middleware + custom notFound + disjoint scoped middleware eliminates
        //    __nfMws and __pyris_compose_head via __pyris_compose2(__h_0, __pyris_not_found, ...).
        let src_nf = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => { var _u = 1; await next(); c.res.headers.set("x-g", String(_u)); });
app.use("/admin/*", async (c, next) => { var _u = 1; await next(); c.res.headers.set("x-a", String(_u)); });
app.notFound((c) => c.json({ error: "nf" }, 404));
app.get("/hi", (c) => c.text("hi"));
export default app;
"#;
        let out_nf = compile_source(src_nf, "r70_nf.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_nf.code.contains("__nfMws")
                && !out_nf.code.contains("function __pyris_compose_head")
                && out_nf.code.contains("if (pathname === \"/admin\" || pathname.startsWith(\"/admin/\")) return __pyris_compose2(__h_0, __h_1,")
                && out_nf.code.contains("return __pyris_compose2(__h_0, __pyris_not_found,"),
            "expected custom notFound + global mw 404 fast path without __nfMws / __pyris_compose_head:\n{}",
            out_nf.code
        );
    }

    #[test]
    fn round71_zero_alloc_pyris_request_query_and_queries() {
        // 1. Context-fallback route using c.req.query() uses zero-alloc __pyris_query / __pyris_query_all,
        //    omits _searchParams / this._url / new URL, and tree-shakes queries() helpers.
        let src_query = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/search", (c) => {
  try {
    return c.json({ q: c.req.query("q") ?? "" });
  } catch {
    return c.text("err", 500);
  } finally { var _fb = 1; }
});
export default app;
"#;
        let out_q = compile_source(src_query, "r71_q.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_q.code.contains("class __PyrisRequest")
                && !out_q.code.contains("_searchParams")
                && !out_q.code.contains("this._url")
                && !out_q.code.contains("new URL(")
                && out_q.code.contains("function __pyris_query(")
                && out_q.code.contains("function __pyris_query_all(")
                && !out_q.code.contains("function __pyris_queries(")
                && !out_q.code.contains("function __pyris_queries_all(")
                && !out_q.code.contains("queries(key)"),
            "expected zero-alloc __PyrisRequest.query without URL allocation or queries helpers:\n{}",
            out_q.code
        );

        // 2. Context-fallback route using c.req.queries() emits only queries() helpers and tree-shakes query() helpers.
        let src_queries = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/tags", (c) => {
  try {
    return c.json({ tags: c.req.queries("tag") ?? [] });
  } catch {
    return c.text("err", 500);
  } finally { var _fb = 1; }
});
export default app;
"#;
        let out_qs = compile_source(src_queries, "r71_qs.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_qs.code.contains("class __PyrisRequest")
                && !out_qs.code.contains("_searchParams")
                && !out_qs.code.contains("new URL(")
                && out_qs.code.contains("function __pyris_queries(")
                && out_qs.code.contains("function __pyris_queries_all(")
                && !out_qs.code.contains("function __pyris_query(")
                && !out_qs.code.contains("function __pyris_query_all(")
                && !out_qs.code.contains("  query(key)"),
            "expected zero-alloc __PyrisRequest.queries without query() helpers:\n{}",
            out_qs.code
        );
    }

    #[test]
    fn round72_zero_clone_ctx_headers_plain_var_and_single_pass_merge() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  try {
    c.header("x-req", "1");
    c.set("user", "alice");
    await next();
  } catch (e) {
    throw e;
  }
});
app.get("/hi", (c) => c.json({ user: c.get("user"), v: c.var.user }, 200, { "x-extra": "1" }));
app.get("/go", (c) => c.redirect("/hi"));
export default app;
"#;
        let out = compile_source(src, "r72.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.code.contains("class __PyrisContext")
                && !out.code.contains("new Headers(this._headers)")
                && !out.code.contains("new Map()")
                && !out.code.contains("Object.fromEntries(this._var)")
                && !out.code.contains("Object.entries(extra)")
                && !out.code.contains("let hasAny = false;")
                && out.code.contains("const h = this._headers || new Headers();")
                && out.code.contains("Object.hasOwn(this._var, key)")
                && out.code.contains("for (const k in extra) h.set(k, extra[k]);"),
            "expected zero-clone _headers reuse, plain object _var, and single-pass _mergeExistingHeaders:\n{}",
            out.code
        );
    }

    #[test]
    fn round73_known_official_import_runtime_tree_shaking() {
        // 1. App using official `hono/etag` + `hono/timing` + `hono/timeout` does NOT fall back
        //    to RuntimeFeatures::full() — unused query/parseBody/valid/render/redirect helpers are pruned.
        let src_known = r#"
import { Hono } from "hono";
import { etag } from "hono/etag";
import { jwt } from "hono/jwt";
import { timeout } from "hono/timeout";
const app = new Hono();
app.use("/etag", etag());
app.use("/jwt", jwt({ secret: "s", alg: "RS256" }));
app.use("/slow", timeout(100));
app.get("/etag", (c) => c.text("cached"));
app.get("/jwt", (c) => c.json({ ok: true }));
app.get("/slow", (c) => c.text("ok"));
export default app;
"#;
        let out_k = compile_source(src_known, "r73_known.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_k.code.contains("class __PyrisContext")
                && out_k.code.contains("class __PyrisRequest")
                && !out_k.code.contains("function __pyris_query(")
                && !out_k.code.contains("function __pyris_queries(")
                && !out_k.code.contains("function __pyris_query_all(")
                && !out_k.code.contains("function __pyris_queries_all(")
                && !out_k.code.contains("parseBody()")
                && !out_k.code.contains("addValidatedData(")
                && !out_k.code.contains("setRenderer(")
                && !out_k.code.contains("redirect(")
                && out_k.code.contains("header(name)")
                && out_k.code.contains("set(key, value)"),
            "expected known official imports to tree-shake unused runtime methods:\n{}",
            out_k.code
        );

        // 2. App with an unknown external middleware import still conservatively keeps full runtime.
        let src_unknown = r#"
import { Hono } from "hono";
import { customMw } from "some-third-party-mw";
const app = new Hono();
app.use("*", customMw());
app.get("/", (c) => c.text("ok"));
export default app;
"#;
        let out_u =
            compile_source(src_unknown, "r73_unknown.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_u.code.contains("query(key)")
                && out_u.code.contains("queries(key)")
                && out_u.code.contains("parseBody()")
                && out_u.code.contains("setRenderer("),
            "expected unknown external import to keep conservative full runtime:\n{}",
            out_u.code
        );
    }

    #[test]
    fn round74_zero_context_zero_url_app_mount() {
        // 1. app.mount("/legacy", legacyFetch) without middlewares compiles Zero-Context & Zero-URL.
        let src_prefix = r#"
import { Hono } from "hono";
const legacyFetch = (req: Request) => new Response(new URL(req.url).pathname);
const app = new Hono();
app.mount("/legacy", legacyFetch);
export default app;
"#;
        let out_p =
            compile_source(src_prefix, "r74_prefix.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_p.code.contains("class __PyrisContext")
                && !out_p.code.contains("__pyris_single")
                && !out_p.code.contains("new URL(c.req.url)")
                && out_p.code.contains("(legacyFetch)(new Request(__url.slice(0, __pathStart)"),
            "expected app.mount('/legacy', ...) to compile Zero-Context & Zero-URL:\n{}",
            out_p.code
        );

        // 2. app.mount("/", rootFetch) compiles Zero-Context directly without rebuilding Request.
        let src_root = r#"
import { Hono } from "hono";
const rootFetch = (req: Request) => new Response(req.url);
const app = new Hono();
app.mount("/", rootFetch);
export default app;
"#;
        let out_r = compile_source(src_root, "r74_root.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_r.code.contains("class __PyrisContext")
                && !out_r.code.contains("__pyris_single")
                && out_r
                    .code
                    .contains("return (rootFetch)(request, env, executionCtx);"),
            "expected app.mount('/', ...) to compile Zero-Context directly:\n{}",
            out_r.code
        );

        // 3. app.mount("/legacy", legacyFetch) WITH fused static header middleware still avoids
        //    `new URL(c.req.url)` while preserving middleware header execution via fallback.
        let src_mw = r#"
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
const legacyFetch = (req: Request) => new Response(new URL(req.url).pathname);
const app = new Hono();
app.use("*", secureHeaders());
app.mount("/legacy", legacyFetch);
export default app;
"#;
        let out_m = compile_source(src_mw, "r74_mw.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_m.code.contains("new URL(c.req.url)")
                && out_m.code.contains("indexOf(\"/\", 8)")
                && out_m.code.contains("class __PyrisContext"),
            "expected app.mount with middleware to use zero-URL slicing in fallback wrapper:\n{}",
            out_m.code
        );
    }

    #[test]
    fn round75_zero_context_custom_not_found_with_middlewares() {
        // 1. Custom JSON app.notFound + secureHeaders + cors + scoped guard fuses 100% Zero-Context
        //    and tree-shakes __PyrisContext / __pyris_not_found / __pyris_compose entirely.
        let src_full = r#"
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
import { cors } from "hono/cors";
const app = new Hono();
app.use("*", secureHeaders());
app.use("/api/*", cors({ origin: "https://example.com" }));
app.use("/admin/*", async (c, next) => {
  if (c.req.header("x-admin") !== "secret") return c.text("Forbidden", 403);
  await next();
});
app.get("/api/ping", (c) => c.json({ ok: true }));
app.notFound((c) => c.json({ error: "not_found", path: c.req.path }, 404));
export default app;
"#;
        let out_f = compile_source(src_full, "r75_full.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_f.code.contains("class __PyrisContext")
                && !out_f.code.contains("__pyris_not_found")
                && !out_f.code.contains("__pyris_compose")
                && out_f.code.contains("\"{\\\"error\\\":\\\"not_found\\\",\\\"path\\\":\"")
                && out_f.code.contains("access-control-allow-origin"),
            "expected custom app.notFound + middlewares to fuse 100% Zero-Context:\n{}",
            out_f.code
        );

        // 2. Custom JSON app.notFound + global requestId fuses 100% Zero-Context with dynamic header.
        let src_rid = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
const app = new Hono();
app.use("*", requestId());
app.get("/", (c) => c.text("ok"));
app.notFound((c) => c.json({ error: "missing", path: c.req.path }, 404));
export default app;
"#;
        let out_r = compile_source(src_rid, "r75_rid.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_r.code.contains("class __PyrisContext")
                && !out_r.code.contains("__pyris_not_found")
                && out_r.code.contains("__r.headers.set(\"x-request-id\", __pyris_req_id)")
                && out_r.code.contains("\"{\\\"error\\\":\\\"missing\\\",\\\"path\\\":\""),
            "expected custom app.notFound + requestId to fuse 100% Zero-Context:\n{}",
            out_r.code
        );

        // 3. When a non-inlined route still forces __PyrisContext, custom app.notFound fuses on 404
        //    while retaining Context methods (e.g., json) needed by custom app.onError.
        let src_mixed = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  await next();
  c.header("x-powered-by", "Pyris");
});
app.get("/custom", (c) => { c.res = new Response("custom"); });
app.notFound((c) => c.json({ error: "not_found", path: c.req.path }, 404));
app.onError((err, c) => c.json({ error: err.message }, 500));
export default app;
"#;
        let out_m = compile_source(src_mixed, "r75_mixed.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_m.code.contains("class __PyrisContext")
                && out_m.code.contains("json(data, status, headers)")
                && out_m.code.contains("\"{\\\"error\\\":\\\"not_found\\\",\\\"path\\\":\""),
            "expected mixed app to fuse 404 and keep Context.json for onError:\n{}",
            out_m.code
        );
    }

    #[test]
    fn feature_trailing_slash_and_body_limit_fusion() {
        let src = r#"
import { Hono } from "hono";
import { trimTrailingSlash, appendTrailingSlash } from "hono/trailing-slash";
import { bodyLimit } from "hono/body-limit";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("*", trimTrailingSlash());
app.use("/docs/*", appendTrailingSlash({ alwaysRedirect: true }));
app.use("/upload/*", bodyLimit({ maxSize: 16 * 1024 }));
app.get("/hello", (c) => c.text("world"));
app.get("/docs/guide/", (c) => c.text("guide"));
app.post("/upload/data", async (c) => c.text(await c.req.text()));
export default app;
"#;
        let out = compile_source(src, "f_ts_bl.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext")
                && !out.code.contains("hono/trailing-slash")
                && !out.code.contains("hono/body-limit")
                && !out.code.contains("hono/powered-by")
                && out.code.contains("status: 301")
                && out.code.contains("16384")
                && out.code.contains("async function __pyris_body_limit(req, max)")
                && out.code.contains("Payload Too Large"),
            "expected trailing-slash + body-limit to fuse 100% Zero-Context and prune imports:\n{}",
            out.code
        );
    }

    #[test]
    fn feature_aot_rpc_client_generation() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();
app.get("/health", (c) => c.json({ ok: true, uptime: 42 }));
app.get("/users/:id", (c) => c.json({ id: c.req.param("id"), active: true }));
app.post("/users", async (c) => {
  const body = await c.req.json();
  return c.json({ created: true, name: "ok" }, 201);
});
app.get("/files/:name/:ext?", (c) => c.json({ name: c.req.param("name") }));
export default app;
"#;
        let out = generate_client_source(src, "rpc.ts").unwrap();
        assert_eq!(out.route_count, 4);
        assert!(
            out.code.contains("export interface PyrisClient")
                && out.code.contains("export function createClient(")
                && out.code.contains("health: {")
                && out.code.contains("Promise<PyrisResponse<{ ok: boolean; uptime: number }>>")
                && out.code.contains("param: { id: string }")
                && out.code.contains("Promise<PyrisResponse<{ id: string; active: boolean }>>")
                && out.code.contains("json?: unknown")
                && out.code.contains("param: { name: string; ext?: string }"),
            "unexpected generated RPC client:\n{}",
            out.code
        );
    }

    #[test]
    fn round76_zero_context_throw_with_static_mw_and_fast_hesc() {
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  await next();
  c.header("x-powered-by", "Pyris");
});
app.get("/boom", () => { throw new Error("kaboom"); });
app.onError((err, c) => c.json({ error: err.message }, 500));
export default app;
"#;
        let out = compile_source(src, "r76_throw.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext")
                && !out.code.contains("__pyris_compose")
                && !out.code.contains("const __h_")
                && out.code.contains("const err = new Error(\"kaboom\");")
                && out.code.contains("\"x-powered-by\": \"Pyris\""),
            "expected throw route with static mw + onError to fuse 100% Zero-Context and prune dead handlers:\n{}",
            out.code
        );

        let jsx_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/hi/:name", (c) => c.html(<h1>{c.req.param("name")}</h1>));
export default app;
"#;
        let out_jsx = compile_source(jsx_src, "r76_jsx.tsx", &CompileOptions::default()).unwrap();
        assert!(
            out_jsx.code.contains("if (n < 48)") && out_jsx.code.contains("c <= 62"),
            "expected length-gated <48 fast HTML escape scan:\n{}",
            out_jsx.code
        );
    }

    #[test]
    fn round77_zero_context_logger_and_timeout_fusion() {
        let src = r#"
import { Hono } from "hono";
import { logger } from "hono/logger";
import { timeout } from "hono/timeout";

const logs: string[] = [];
const app = new Hono();
app.use("/logged/*", logger((msg) => { logs.push(msg); }));
app.use("/slow/*", timeout(25));

app.get("/logged/ping", (c) => c.text("pong"));
app.get("/slow/fast", (c) => c.text("quick"));
app.get("/slow/hang", async (c) => {
  await new Promise((r) => setTimeout(r, 80));
  return c.text("late");
});

export default app;
"#;
        let out = compile_source(src, "r77.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("class __PyrisContext")
                && !out.code.contains("__pyris_compose")
                && !out.code.contains("hono/logger")
                && !out.code.contains("hono/timeout")
                && out.code.contains("function __pyris_log_end(")
                && out.code.contains("function __pyris_timeout(")
                && out.code.contains("case \"/slow/fast\": return __isHead ? new Response(null, __HDR_0) : new Response(\"quick\", __HDR_0);")
                && out.code.contains("__pyris_timeout((async () =>"),
            "expected Zero-Context fusion & import pruning for hono/logger and hono/timeout:\n{}",
            out.code
        );
    }

    #[test]
    fn round78_zero_context_timing_and_disjoint_404_fusion() {
        let src = r#"
import { Hono } from "hono";
import { timing, startTime, endTime, setMetric } from "hono/timing";
import { logger } from "hono/logger";
import { jwt } from "hono/jwt";

const app = new Hono();
app.use("/logged/*", logger());
app.use("/timed/*", timing({ crossOrigin: true }));
app.use("/compressed/*", jwt({ secret: "s", alg: "RS256" }));

app.get("/logged/a", (c) => c.text("a"));
app.get("/timed/simple", (c) => c.text("fast"));
app.get("/timed/work", (c) => {
  startTime(c, "db", "DB Query");
  endTime(c, "db");
  setMetric(c, "cache", 0.5, "Cache Hit");
  return c.text("done");
});
app.get("/compressed/c", (c) => c.text("c"));

export default app;
"#;
        let out = compile_source(src, "r78.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/timing")
                && !out.code.contains("hono/logger")
                && out.code.contains("hono/jwt")
                && out.code.contains("function __pyris_timing_end(")
                && out.code.contains("function __pyris_timing_finish(")
                && out.code.contains("__pyris_tm_start(__tm, \"db\", \"DB Query\")")
                && out.code.contains("__pyris_tm_end(__tm, \"db\")")
                && out.code.contains("__pyris_tm_set(__tm, \"cache\", .5, \"Cache Hit\")"),
            "expected Zero-Context hono/timing + disjoint 404 fusion & import pruning:\n{}",
            out.code
        );
    }

    #[test]
    fn round79_zero_context_etag_static_sha1_and_dynamic() {
        // 1. Static-only app: compile-time SHA-1 folding (FIPS 180-4 vector "abc"), weak ETag,
        //    outer poweredBy preserved on 200 & 304, zero __pyris_etag helper, zero __PyrisContext.
        let src_static = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { etag } from "hono/etag";

const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("/etag/*", etag());
app.use("/weak/*", etag({ weak: true }));
app.get("/etag/abc", (c) => c.text("abc"));
app.get("/weak/abc", (c) => c.text("abc"));
app.post("/etag/submit", (c) => c.text("posted"));

export default app;
"#;
        let out_static = compile_source(src_static, "r79_static.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_static.code.contains("hono/etag")
                && !out_static.code.contains("hono/powered-by")
                && !out_static.code.contains("__PyrisContext")
                && !out_static.code.contains("async function __pyris_etag(")
                && out_static.code.contains("function __pyris_etag_match(")
                && out_static.code.contains("a9993e364706816aba3e25717850c26c9cd0d89d")
                && out_static.code.contains("W/\\\"a9993e364706816aba3e25717850c26c9cd0d89d\\\"")
                && out_static.code.contains("status: 304"),
            "expected static compile-time SHA-1 etag folding with zero __pyris_etag helper:\n{}",
            out_static.code
        );

        // 2. Dynamic route: Zero-Context __pyris_etag helper with crypto.subtle.digest("SHA-1"),
        //    pruning hono/etag import and __PyrisContext.
        let src_dyn = r#"
import { Hono } from "hono";
import { etag } from "hono/etag";

const app = new Hono();
app.use("/dyn/*", etag({ retainedHeaders: ["cache-control", "x-custom"] }));
app.get("/dyn/:name", (c) => c.text("hi " + c.req.param("name")));

export default app;
"#;
        let out_dyn = compile_source(src_dyn, "r79_dyn.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_dyn.code.contains("hono/etag")
                && !out_dyn.code.contains("__PyrisContext")
                && out_dyn.code.contains("async function __pyris_etag(")
                && out_dyn.code.contains("__pyris_etag(new Response(")
                && out_dyn.code.contains("[\"cache-control\", \"x-custom\"]"),
            "expected dynamic Zero-Context __pyris_etag with custom retainedHeaders:\n{}",
            out_dyn.code
        );
    }

    #[test]
    fn round80_zero_context_compress_fusion() {
        // 1. Default compress() + custom encoding/threshold + 404 fusion:
        //    prunes `hono/compress` import, eliminates `__PyrisContext`, emits `__pyris_compress`.
        let src = r#"
import { Hono } from "hono";
import { compress } from "hono/compress";

const app = new Hono();
app.use("/compressed/*", compress());
app.use("/gzip/*", compress({ encoding: "gzip", threshold: 512 }));
app.get("/compressed/big", (c) => c.json({ payload: "hello".repeat(300) }));
app.get("/gzip/item/:id", async (c) => {
  const id = c.req.param("id");
  return c.text(id.repeat(200));
});

export default app;
"#;
        let out = compile_source(src, "r80.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/compress")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("function __pyris_compress(")
                && out.code.contains("new CompressionStream(")
                && out.code.contains(", request, null, 1024)")
                && out.code.contains(", request, \"gzip\", 512)")
                && out.code.contains("if (pathname === \"/compressed\" || pathname.startsWith(\"/compressed/\"))"),
            "expected Zero-Context hono/compress fusion, import pruning, and 404 fusion:\n{}",
            out.code
        );

        // 2. Custom contentTypeFilter bails out safely to runtime hono/compress
        let src_bail = r#"
import { Hono } from "hono";
import { compress } from "hono/compress";

const app = new Hono();
app.use("/custom/*", compress({ contentTypeFilter: () => true }));
app.get("/custom/a", (c) => c.text("a"));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r80_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("hono/compress")
                && !out_bail.code.contains("function __pyris_compress("),
            "expected compress({{ contentTypeFilter }}) to bail out cleanly to runtime middleware:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round81_zero_context_jwt_fusion() {
        // 1. HMAC HS256 + cookie + verification options + c.get("jwtPayload") promotion + 404 fusion:
        //    prunes `hono/jwt` import, eliminates `__PyrisContext`, emits `__pyris_jwt_verify` & `__pyris_jwt_401`.
        let src = r#"
import { Hono } from "hono";
import { jwt } from "hono/jwt";

const app = new Hono();
app.use("/jwt/*", jwt({ secret: "pyris-super-secret", alg: "HS256" }));
app.use("/cookie/*", jwt({
  secret: "cookie-secret",
  alg: "HS384",
  cookie: "auth_tok",
  realm: "api",
  verification: { iss: "pyris", aud: ["web", "ios"], exp: true, nbf: false },
}));
app.get("/jwt/me", (c) => {
  const payload = c.get("jwtPayload");
  return c.json({ sub: payload.sub });
});
app.get("/cookie/me", (c) => c.json({ sub: c.var.jwtPayload.sub }));

export default app;
"#;
        let out = compile_source(src, "r81.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/jwt")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("async function __pyris_jwt_verify(")
                && out.code.contains("function __pyris_jwt_401(")
                && out.code.contains("const __PYRIS_JWT_KEYS = new Map();")
                && out.code.contains("await __pyris_jwt_verify(__jt0, \"pyris-super-secret\", \"HS256\", null)")
                && out.code.contains("__pyris_get_cookie(request, \"auth_tok\")")
                && out.code.contains("iss: \"pyris\"")
                && out.code.contains("aud: [\"web\", \"ios\"]")
                && out.code.contains("nbf: false")
                && out.code.contains("__pyris_jwt_0"),
            "expected Zero-Context hono/jwt fusion, jwtPayload promotion, cookie fallback, and import pruning:\n{}",
            out.code
        );

        // 2. Asymmetric RS256 bails out safely to runtime hono/jwt
        let src_bail = r#"
import { Hono } from "hono";
import { jwt } from "hono/jwt";

const app = new Hono();
app.use("/rsa/*", jwt({ secret: "pub-pem", alg: "RS256" }));
app.get("/rsa/me", (c) => c.text("ok"));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r81_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("hono/jwt")
                && !out_bail.code.contains("async function __pyris_jwt_verify("),
            "expected RS256 jwt() to bail out cleanly to runtime middleware:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round82_zero_context_pretty_json_fusion() {
        // 1. Default prettyJSON() + custom { space: 4, query: "fmt", force: true } + non-JSON elimination:
        //    prunes `hono/pretty-json`, eliminates `__PyrisContext`, emits `__pyris_pretty_json`,
        //    uses O(1) sync fast-path when `?pretty` is absent, and eliminates no-op on `c.text(...)`.
        let src = r#"
import { Hono } from "hono";
import { prettyJSON } from "hono/pretty-json";

const app = new Hono();
app.use("/api/*", prettyJSON());
app.use("/forced/*", prettyJSON({ space: 4, query: "fmt", force: true }));
app.get("/api/data", (c) => c.json({ ok: true, n: 1 }));
app.get("/api/plain", (c) => c.text("plain"));
app.get("/forced/data", (c) => c.json({ ok: true }));

export default app;
"#;
        let out = compile_source(src, "r82.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/pretty-json")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("async function __pyris_pretty_json(")
                && out.code.contains("__pyris_query(__url, __queryStart, \"pretty\") !== undefined")
                && out.code.contains("__pyris_pretty_json(__pr, 2)")
                && out.code.contains("__pyris_pretty_json(")
                && out.code.contains(", 4)")
                && out.code.contains("case \"/api/plain\": return __isHead ? new Response(null, __HDR_0) : new Response(\"plain\", __HDR_0);"),
            "expected Zero-Context hono/pretty-json fusion, sync fast-path, non-JSON elimination, and import pruning:\n{}",
            out.code
        );

        // 2. Dynamic option bails out safely to runtime hono/pretty-json
        let src_bail = r#"
import { Hono } from "hono";
import { prettyJSON } from "hono/pretty-json";

const app = new Hono();
app.use("/dyn/*", prettyJSON({ space: Number("2") }));
app.get("/dyn/data", (c) => c.json({ ok: true }));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r82_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("hono/pretty-json")
                && !out_bail.code.contains("async function __pyris_pretty_json("),
            "expected dynamic prettyJSON() to bail out cleanly to runtime middleware:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round83_zero_context_language_detector_fusion() {
        // 1. languageDetector() with default cookie caching + caches: false + path order:
        //    prunes `hono/language`, eliminates `__PyrisContext`, emits `__pyris_detect_lang`,
        //    promotes `c.get("language")` / `c.var.language` to `__pyris_lang` (known string -> fast JSON),
        //    and appends pre-serialized Set-Cookie only when detected.
        let src = r#"
import { Hono } from "hono";
import { languageDetector } from "hono/language";

const app = new Hono();
app.use("/i18n/*", languageDetector({
  supportedLanguages: ["en", "ja", "en-US"],
  fallbackLanguage: "en",
}));
app.use("/nocache/*", languageDetector({
  supportedLanguages: ["en", "fr"],
  fallbackLanguage: "en",
  order: ["path", "querystring", "header"],
  lookupFromPathIndex: 1,
  caches: false,
}));
app.get("/i18n/hello", (c) => c.json({ lang: c.get("language") }));
app.get("/nocache/:lang/hi", (c) => c.json({ lang: c.var.language }));

export default app;
"#;
        let out = compile_source(src, "r83.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/language")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("function __pyris_detect_lang(")
                && out.code.contains("const __pyris_lang_d = __pyris_detect_lang(")
                && out.code.contains("const __pyris_lang = __pyris_lang_d || \"en\";")
                && out.code.contains("Max-Age=31536000; Path=/; HttpOnly; Secure; SameSite=Strict")
                && out.code.contains("__r.headers.append(\"set-cookie\","),
            "expected Zero-Context hono/language fusion, language promotion, Set-Cookie caching, and import pruning:\n{}",
            out.code
        );

        // 2. Unsupported debug: true option bails out safely to runtime hono/language
        let src_bail = r#"
import { Hono } from "hono";
import { languageDetector } from "hono/language";

const app = new Hono();
app.use("/dyn/*", languageDetector({
  supportedLanguages: ["en", "ja"],
  fallbackLanguage: "en",
  debug: true,
}));
app.get("/dyn/hi", (c) => c.json({ lang: c.get("language") }));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r83_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("hono/language")
                && !out_bail.code.contains("function __pyris_detect_lang("),
            "expected debug: true languageDetector() to bail out cleanly:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round84_zero_context_method_not_allowed_fusion() {
        // 1. Static-only routes: prunes `hono/method-not-allowed`, eliminates `__PyrisContext`,
        //    zero overhead on 200 OK routes, and emits O(1) switch + pre-built 405 Allow headers on 404.
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { methodNotAllowed } from "hono/method-not-allowed";

const app = new Hono();
app.use("*", poweredBy());
app.use("*", methodNotAllowed({ app }));
app.get("/users", (c) => c.text("list"));
app.post("/users", (c) => c.text("created", 201));
app.delete("/items", (c) => c.text("deleted"));

export default app;
"#;
        let out = compile_source(src, "r84.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/method-not-allowed")
                && !out.code.contains("hono/powered-by")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("\"allow\": \"GET, HEAD, POST\"")
                && out.code.contains("\"allow\": \"DELETE\"")
                && out.code.contains("\"x-powered-by\": \"Hono\"")
                && out.code.contains("status: 405")
                && out.code.contains("return new Response(\"Method Not Allowed\", __HDR_"),
            "expected Zero-Context hono/method-not-allowed fusion, prebuilt 405 Allow headers, and import pruning:\n{}",
            out.code
        );

        // 2. Custom onMethodNotAllowed callback bails out safely to runtime middleware
        let src_bail = r#"
import { Hono } from "hono";
import { methodNotAllowed } from "hono/method-not-allowed";

const app = new Hono();
app.use("*", methodNotAllowed({ app, onMethodNotAllowed: (c) => c.text("nope", 405) }));
app.get("/a", (c) => c.text("ok"));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r84_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("hono/method-not-allowed"),
            "expected custom onMethodNotAllowed to bail out cleanly:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round85_zero_context_ip_restriction_fusion() {
        // 1. IPv4 static + CIDR rules: prunes `hono/ip-restriction`, eliminates `__PyrisContext`,
        //    emits sync `__pyris_ip4` 32-bit bitmask checks, and fuses into 404.
        let src = r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";

const app = new Hono();
app.use("/admin/*", ipRestriction(
  (c) => c.req.header("x-forwarded-for") || "",
  {
    denyList: ["10.0.0.5", "192.168.100.0/24"],
    allowList: ["10.0.0.0/8", "127.0.0.1"],
  }
));
app.get("/admin/stats", (c) => c.json({ ok: true }));

export default app;
"#;
        let out = compile_source(src, "r85.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/ip-restriction")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("function __pyris_ip4(")
                && out.code.contains("request.headers.get(\"x-forwarded-for\")")
                && out.code.contains(">>> 0")
                && out.code.contains("return new Response(\"Forbidden\""),
            "expected Zero-Context hono/ip-restriction fusion, 32-bit CIDR check, and import pruning:\n{}",
            out.code
        );

        // 2. IPv6 rule or onError callback bails out safely to runtime hono/ip-restriction
        let src_bail = r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";

const app = new Hono();
app.use("/v6/*", ipRestriction(
  (c) => c.req.header("x-real-ip") || "",
  { allowList: ["::1"] }
));
app.get("/v6/ok", (c) => c.text("ok"));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r85_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("hono/ip-restriction")
                && !out_bail.code.contains("function __pyris_ip4("),
            "expected IPv6 rule in ipRestriction() to bail out cleanly:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round86_zero_context_combine_fusion() {
        // 1. every(...) + except(paths, ...) + some(...) fuse cleanly without __PyrisContext or hono/combine
        let src = r#"
import { Hono } from "hono";
import { every, except, some } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
app.use("*", every(poweredBy(), secureHeaders()));
app.use("*", except(["/health", "/public/*"], bearerAuth({ token: "secret" })));
app.use("/partner/*", some(
  (c) => c.req.header("x-api-key") === "partner-key",
  bearerAuth({ token: "partner-bearer" }),
));
app.get("/health", (c) => c.text("ok"));
app.get("/public/info", (c) => c.text("pub"));
app.get("/api/data", (c) => c.json({ ok: true }));
app.get("/partner/items", (c) => c.json({ items: [] }));

export default app;
"#;
        let out = compile_source(src, "r86.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("hono/combine")
                && !out.code.contains("hono/bearer-auth")
                && !out.code.contains("hono/powered-by")
                && !out.code.contains("hono/secure-headers")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("Bearer secret")
                && out.code.contains("partner-key")
                && out.code.contains("Bearer partner-bearer"),
            "expected Zero-Context hono/combine (every/except/some) fusion and import pruning:\n{}",
            out.code
        );
    }

    #[test]
    fn round87_zero_context_method_override_fusion() {
        // 1. Header mode methodOverride({ app, header }) fuses Zero-Context & prunes hono/method-override
        let src_hdr = r#"
import { Hono } from "hono";
import { methodOverride } from "hono/method-override";

const app = new Hono();
app.use("*", methodOverride({ app, header: "X-HTTP-Method-Override" }));
app.get("/items", (c) => c.json({ method: "GET" }));
app.delete("/items", (c) => c.json({ method: "DELETE" }));
app.post("/items", (c) => c.json({ method: "POST" }));

export default app;
"#;
        let out_hdr = compile_source(src_hdr, "r87_hdr.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_hdr.code.contains("hono/method-override")
                && !out_hdr.code.contains("__PyrisContext")
                && out_hdr.code.contains("X-HTTP-Method-Override")
                && out_hdr.code.contains("__pyris_fetch("),
            "expected Zero-Context header methodOverride fusion and import pruning:\n{}",
            out_hdr.code
        );

        // 2. Form mode methodOverride({ app }) fuses Zero-Context & prunes hono/method-override
        let src_form = r#"
import { Hono } from "hono";
import { methodOverride } from "hono/method-override";

const app = new Hono();
app.use("*", methodOverride({ app }));
app.get("/form", (c) => c.text("ok"));
app.delete("/form", (c) => c.text("deleted"));

export default app;
"#;
        let out_form = compile_source(src_form, "r87_form.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_form.code.contains("hono/method-override")
                && !out_form.code.contains("__PyrisContext")
                && out_form.code.contains("\"_method\""),
            "expected Zero-Context form methodOverride fusion and import pruning:\n{}",
            out_form.code
        );

        // 3. Unknown app identifier bails out safely to runtime hono/method-override
        let src_bail = r#"
import { Hono } from "hono";
import { methodOverride } from "hono/method-override";

const app = new Hono();
const other = new Hono();
app.use("*", methodOverride({ app: other }));
app.get("/ok", (c) => c.text("ok"));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r87_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("hono/method-override"),
            "expected unknown app in methodOverride() to bail out cleanly:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round88_zero_context_cache_fusion() {
        // 1. Global & route-level cache({ cacheName, cacheControl, vary, wait, onCacheNotAvailable: false }):
        //    prunes `hono/cache`, eliminates `__PyrisContext`, skips POST routes with 0 overhead,
        //    and uses `__pyris_cache` without startup warning.
        let src = r#"
import { Hono } from "hono";
import { cache } from "hono/cache";

const app = new Hono();
app.use("*", cache({
  cacheName: "my-app",
  cacheControl: "max-age=60, public",
  vary: ["Accept-Encoding", "Accept-Language"],
  wait: true,
  onCacheNotAvailable: false,
}));
app.get("/posts", (c) => c.json({ ok: true }));
app.post("/posts", (c) => c.text("created", 201));

export default app;
"#;
        let out = compile_source(src, "r88.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/cache\"")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("function __pyris_cache(")
                && !out.code.contains("__pyris_cache_w")
                && out.code.contains("\"my-app\"")
                && out.code.contains("\"max-age\"")
                && out.code.contains("\"accept-encoding\""),
            "expected Zero-Context hono/cache fusion and import pruning:\n{}",
            out.code
        );

        // 2. Default onCacheNotAvailable emits `__pyris_cache_w` with Hono-compatible startup log guard
        let src_warn = r#"
import { Hono } from "hono";
import { cache } from "hono/cache";

const app = new Hono();
app.get("/items", cache({ cacheName: "items-cache", cacheableStatusCodes: [200, 404] }), (c) => c.text("items"));

export default app;
"#;
        let out_warn = compile_source(src_warn, "r88_warn.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_warn.code.contains("\"hono/cache\"")
                && !out_warn.code.contains("__PyrisContext")
                && out_warn.code.contains("__pyris_cache_w(")
                && out_warn.code.contains("[200, 404]"),
            "expected __pyris_cache_w with custom cacheableStatusCodes:\n{}",
            out_warn.code
        );

        // 3. Dynamic keyGenerator & cacheName callbacks fuse cleanly to Zero-Context
        let src_dyn = r#"
import { Hono } from "hono";
import { cache } from "hono/cache";

const app = new Hono();
app.get("/dyn", cache({ cacheName: async (c) => "dyn-" + (c.req.header("x-r") ?? "us"), keyGenerator: (c) => c.req.url }), (c) => c.text("dyn"));

export default app;
"#;
        let out_dyn = compile_source(src_dyn, "r88_dyn.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_dyn.code.contains("\"hono/cache\"")
                && !out_dyn.code.contains("__PyrisContext")
                && out_dyn.code.contains("__pyris_cache_w("),
            "expected dynamic keyGenerator/cacheName in cache() to fuse to Zero-Context:\n{}",
            out_dyn.code
        );

        // 4. Unsupported vary: "*" still bails out cleanly to runtime hono/cache
        let src_bail = r#"
import { Hono } from "hono";
import { cache } from "hono/cache";

const app = new Hono();
app.get("/bail", cache({ cacheName: "bail", vary: "*" }), (c) => c.text("bail"));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r88_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("\"hono/cache\""),
            "expected vary: \"*\" in cache() to bail out cleanly:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round89_zero_context_jwk_fusion() {
        // 1. jwk({ keys, alg, allow_anon }) fuses Zero-Context, prunes `hono/jwk`,
        //    emits `__pyris_jwk_verify`, and promotes `c.get("jwtPayload")`.
        let src = r#"
import { Hono } from "hono";
import { jwk } from "hono/jwk";

const pubKey = { kty: "EC", crv: "P-256", kid: "k1", x: "abc", y: "def" };
const app = new Hono();
app.use("/api/*", jwk({ keys: [pubKey], alg: ["ES256"] }));
app.use("/opt/*", jwk({ keys: [pubKey], alg: ["ES256"], allow_anon: true }));
app.get("/api/me", (c) => c.json({ sub: c.get("jwtPayload").sub }));
app.get("/opt/info", (c) => {
  const p = c.get("jwtPayload");
  return c.json({ authed: !!p });
});

export default app;
"#;
        let out = compile_source(src, "r89.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/jwk\"")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("async function __pyris_jwk_verify(")
                && out.code.contains("[\"ES256\"]")
                && out.code.contains("[pubKey]"),
            "expected Zero-Context hono/jwk fusion, jwtPayload promotion, and import pruning:\n{}",
            out.code
        );

        // 2. Named keys function identifier bails out safely to runtime hono/jwk
        //    (inline dynamic keys(c) callbacks fuse Zero-Context as of Cycle 115)
        let src_bail = r#"
import { Hono } from "hono";
import { jwk } from "hono/jwk";

declare function loadKeys(c: unknown): Promise<unknown[]>;
const app = new Hono();
app.use("/dyn/*", jwk({ keys: loadKeys, alg: ["RS256"] }));
app.get("/dyn/ok", (c) => c.text("ok"));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r89_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("\"hono/jwk\""),
            "expected named keys callback identifier in jwk() to bail out cleanly:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round90_zero_context_mount_fusion() {
        // 1. Default mount(handler) and mount(handler, { replaceRequest: false }) fuse Zero-Context
        //    and prune `hono/mount` import (including 404 fallback path).
        let src = r#"
import { Hono } from "hono";
import { mount } from "hono/mount";

const sub = (req: Request) => new Response("sub:" + new URL(req.url).pathname);
const raw = (req: Request) => new Response("raw:" + new URL(req.url).pathname);
const app = new Hono();
app.use("/api/*", mount(sub));
app.use("/raw/*", mount(raw, { replaceRequest: false }));
app.get("/health", (c) => c.text("ok"));

export default app;
"#;
        let out = compile_source(src, "r90.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/mount\"")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("function __pyris_mount_req(")
                && out.code.contains("await (sub)(")
                && out.code.contains("await (raw)(request, env, executionCtx)"),
            "expected Zero-Context hono/mount fusion and import pruning:\n{}",
            out.code
        );

        // 2. Custom optionHandler bails out safely to runtime hono/mount
        let src_bail = r#"
import { Hono } from "hono";
import { mount } from "hono/mount";

const sub = (req: Request) => new Response("sub");
const app = new Hono();
app.use("/api/*", mount(sub, { optionHandler: (c) => [c.env] }));
app.get("/health", (c) => c.text("ok"));

export default app;
"#;
        let out_bail = compile_source(src_bail, "r90_bail.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_bail.code.contains("\"hono/mount\""),
            "expected custom optionHandler in mount() to bail out cleanly:\n{}",
            out_bail.code
        );
    }

    #[test]
    fn round91_zero_context_factory_and_handler_unwrapping() {
        // 1. createFactory().createApp(), createMiddleware, defineMiddleware,
        //    factory.createMiddleware, factory.createHandlers + ...spread all unwrap to
        //    100% Zero-Context and prune `hono/factory` + `hono/handler` imports and dead bindings.
        let src = r#"
import { createFactory, createMiddleware } from "hono/factory";
import { defineMiddleware } from "hono/handler";

const factory = createFactory({ defaultAppOptions: { strict: false } });

const authMw = createMiddleware(async (c, next) => {
  const token = c.req.header("x-token");
  if (!token) return c.text("unauthorized", 401);
  c.set("user", token);
  await next();
});

const tagMw = defineMiddleware(async (c, next) => {
  await next();
  c.header("X-Tagged", "1");
});

const traceMw = factory.createMiddleware(async (c, next) => {
  await next();
  c.header("X-Trace", "yes");
});

const meHandlers = factory.createHandlers(authMw, undefined, (c) => {
  return c.json({ user: c.get("user") });
});

const app = factory.createApp();
app.use("/api/*", tagMw);
app.get("/api/me", ...meHandlers);
app.get("/api/ping", traceMw, (c) => c.text("pong"));

export default app;
"#;
        let out = compile_source(src, "r91.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/factory\"")
                && !out.code.contains("\"hono/handler\"")
                && !out.code.contains("__PyrisContext")
                && !out.code.contains("const factory")
                && !out.code.contains("const authMw")
                && !out.code.contains("const meHandlers")
                && out.code.contains("x-tagged")
                && out.code.contains("x-trace"),
            "expected 100% Zero-Context unwrapping and import/binding pruning:\n{}",
            out.code
        );

        // 2. Inline createFactory().createApp().get(...) chaining + inline ...factory.createHandlers(...)
        let src_inline = r#"
import { createFactory } from "hono/factory";

const f = createFactory();
const app = f.createApp().get("/hi", ...f.createHandlers((c) => c.text("hi")));
export default app;
"#;
        let out_inline = compile_source(src_inline, "r91_inline.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_inline.code.contains("\"hono/factory\"")
                && !out_inline.code.contains("__PyrisContext")
                && out_inline.code.contains("\"hi\""),
            "expected chained factory.createApp().get(...f.createHandlers()) to fuse:\n{}",
            out_inline.code
        );

        // 3. createFactory({ initApp }) statically replays initApp on every createApp() instance
        let src_init = r#"
import { createFactory } from "hono/factory";

const f = createFactory({
  initApp(app) {
    app.use("*", async (c, next) => {
      c.set("initFlag", "ok");
      await next();
      c.header("X-Init-App", "1");
    });
  },
});
const app = f.createApp();
app.get("/check", (c) => c.json({ flag: c.get("initFlag") }));
export default app;
"#;
        let out_init = compile_source(src_init, "r91_init.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_init.code.contains("\"hono/factory\"")
                && !out_init.code.contains("__PyrisContext")
                && out_init.code.contains("x-init-app"),
            "expected createFactory({{ initApp }}) to fuse to 100% Zero-Context:\n{}",
            out_init.code
        );

        // 4. Unsupported dynamic control flow inside createFactory({ initApp }) still bails out cleanly
        let src_bad_init = r#"
import { createFactory } from "hono/factory";

const f = createFactory({
  initApp(app) {
    for (let i = 0; i < 2; i++) {
      app.get("/" + i, (c) => c.text("x"));
    }
  },
});
const app = f.createApp();
export default app;
"#;
        assert!(
            compile_source(src_bad_init, "r91_bad_init.ts", &CompileOptions::default()).is_err(),
            "expected dynamic control-flow initApp to bail out cleanly"
        );
    }

    #[test]
    fn round92_zero_context_accepts_fusion() {
        let src = r#"
import { Hono } from "hono";
import { accepts, accepts as negotiate } from "hono/accepts";

const app = new Hono();

app.use("/i18n/*", async (c, next) => {
  const lang = negotiate(c, {
    header: "Accept-Language",
    supports: ["en", "ja", "fr"],
    default: "en",
  });
  c.set("lang", lang);
  await next();
});

app.get("/i18n/hello", (c) => c.json({ lang: c.get("lang") }));

app.get("/feed", (c) => {
  const fmt = accepts(c, {
    header: "Accept",
    supports: ["application/json", "text/html", "text/plain"],
    default: "text/html",
  });
  return c.text(fmt);
});

export default app;
"#;
        let out = compile_source(src, "r92.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/accepts\"")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("function __pyris_accepts(")
                && out.code.contains("__pyris_accepts(request,"),
            "expected Zero-Context hono/accepts fusion and import pruning:\n{}",
            out.code
        );
    }

    #[test]
    fn round93_zero_context_hono_route_folding() {
        let src = r#"
import { Hono } from "hono";
import { routePath, baseRoutePath, basePath, matchedRoutes } from "hono/route";

const app = new Hono();
app.use("/api/*", async (c, next) => {
  await next();
  c.header("X-Api", "1");
});
app.get("/users/:id", (c) => c.json({
  rp: routePath(c),
  brp: baseRoutePath(c),
  bp: basePath(c),
  count: matchedRoutes(c).length,
}));
const api = app.basePath("/api");
api.get("/items/:id", (c) => c.json({
  rp: routePath(c),
  rp0: routePath(c, 0),
  rpNeg: routePath(c, -1),
  brp: baseRoutePath(c),
  bp: basePath(c),
  mr: matchedRoutes(c),
}));
const sub = new Hono();
sub.get("/ping", (c) => c.text(basePath(c) + ":" + routePath(c)));
app.route("/v1", sub);

export default app;
"#;
        let out = compile_source(src, "r93.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/route\"")
                && !out.code.contains("__PyrisContext")
                && out.code.contains(r#"\"rp\":\"/users/:id\",\"brp\":\"/\",\"bp\":\"/\",\"count\":1"#)
                && out.code.contains(r#"\"rp\":\"/api/items/:id\",\"rp0\":\"/api/*\",\"rpNeg\":\"/api/items/:id\",\"brp\":\"/api\",\"bp\":\"/api\""#)
                && out.code.contains("\"/v1\"")
                && out.code.contains("\"/v1/ping\""),
            "expected Zero-Context hono/route constant folding and import pruning:\n{}",
            out.code
        );
    }

    #[test]
    fn round94_zero_context_signed_cookie_fusion() {
        let src = r#"
import { Hono } from "hono";
import { getSignedCookie, setSignedCookie, setCookie } from "hono/cookie";

const SECRET = "super-secret-key-94";
const app = new Hono();

app.post("/login/:id", async (c) => {
  const id = c.req.param("id");
  await setSignedCookie(c, "sid", id, SECRET, { path: "/", httpOnly: true, sameSite: "Lax" });
  await setSignedCookie(c, "sec", "ok", SECRET, { prefix: "secure", httpOnly: true });
  return c.json({ ok: true, id });
});

app.get("/me", async (c) => {
  const sid = await getSignedCookie(c, SECRET, "sid");
  const sec = await getSignedCookie(c, SECRET, "sec", "secure");
  return c.json({ sid: sid ?? null, sec: sec ?? null });
});

app.get("/all", async (c) => {
  const all = await getSignedCookie(c, SECRET);
  return c.json(all);
});

app.get("/theme/:t", (c) => {
  const t = c.req.param("t");
  setCookie(c, "theme", t, { path: "/" });
  return c.text(t);
});

export default app;
"#;
        let out = compile_source(src, "r94.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/cookie\"")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("const __PYRIS_SC_KEYS = new Map();")
                && out.code.contains("async function __pyris_sign_cookie(")
                && out.code.contains("async function __pyris_get_signed_cookie(")
                && out.code.contains("async function __pyris_get_signed_cookies(")
                && out.code.contains("__r.headers.append(\"set-cookie\",")
                && out.code.contains("\"__Secure-sec\""),
            "expected Zero-Context hono/cookie signed cookie & dynamic setCookie fusion and import pruning:\n{}",
            out.code
        );
    }

    #[test]
    fn round95_zero_context_streaming_fusion() {
        let src = r#"
import { Hono } from "hono";
import { stream, streamText, streamSSE } from "hono/streaming";

const app = new Hono();

app.get("/raw", (c) => {
  return stream(c, async (s) => {
    await s.write(new Uint8Array([104, 105]));
  });
});

app.get("/text/:name", (c) => {
  const name = c.req.param("name");
  return streamText(c, async (s) => {
    await s.writeln("hello " + name);
  });
});

app.get("/sse", (c) => {
  return streamSSE(c, async (s) => {
    await s.writeSSE({ event: "tick", data: "1", id: "0" });
  }, async (err, s) => {
    await s.writeSSE({ event: "custom", data: err.message });
  });
});

export default app;
"#;
        let out = compile_source(src, "r95.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/streaming\"")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("class __PyrisStream")
                && out.code.contains("class __PyrisSSEStream extends __PyrisStream")
                && out.code.contains("function __pyris_stream(")
                && out.code.contains("function __pyris_stream_sse(")
                && out.code.contains("text/event-stream")
                && out.code.contains("text/plain; charset=UTF-8"),
            "expected Zero-Context hono/streaming fusion and import pruning:\n{}",
            out.code
        );
    }

    #[test]
    fn round96_zero_context_adapter_and_proxy_fusion() {
        let src = r#"
import { Hono } from "hono";
import { env, getRuntimeKey } from "hono/adapter";
import { proxy } from "hono/proxy";

const app = new Hono();

app.get("/rt", (c) => c.json({ rt: getRuntimeKey(), key: env(c).API_KEY ?? "none" }));
app.get("/rt-workerd", (c) => c.json({ key: env(c, "workerd").SECRET }));
app.get("/p/:id", (c) => proxy("https://upstream.example/items/" + c.req.param("id"), c.req));
app.post("/p-custom", async (c) => {
  const res = await proxy("https://upstream.example/echo", { raw: c.req.raw, headers: { "x-fwd": "1" } });
  return c.text(await res.text());
});

export default app;
"#;
        let out = compile_source(src, "r96.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("\"hono/adapter\"")
                && !out.code.contains("\"hono/proxy\"")
                && !out.code.contains("__PyrisContext")
                && out.code.contains("const __PYRIS_RUNTIME_KEY =")
                && out.code.contains("function __pyris_env(")
                && out.code.contains("async function __pyris_proxy(")
                && out.code.contains("__pyris_proxy(\"https://upstream.example/items/\""),
            "expected Zero-Context hono/adapter & hono/proxy fusion and import pruning:\n{}",
            out.code
        );
    }

    #[test]
    fn round97_zero_context_dyn_header_and_new_response() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/dyn/:id", (c) => {
  const id = c.req.param("id");
  c.header("X-User-Id", id);
  c.header("Vary", "Accept-Encoding", { append: true });
  c.header("Vary", "Origin", { append: true });
  c.header("X-Drop", "temp");
  c.header("X-Drop", undefined);
  return c.json({ id });
});

app.get("/nr/:val", (c) => {
  const val = c.req.param("val");
  return c.newResponse(val, { status: 201, headers: { "x-mode": "nr" } });
});

app.get("/init-obj", (c) => c.text("created", { status: 201, headers: { "x-tag": "ok" } }));

export default app;
"#;
        let out = compile_source(src, "r97.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("__r.headers.set(\"x-user-id\"")
                && out.code.contains("__r.headers.append(\"vary\", \"Accept-Encoding\")")
                && out.code.contains("__r.headers.append(\"vary\", \"Origin\")")
                && out.code.contains("__r.headers.delete(\"x-drop\")")
                && out.code.contains("\"x-mode\": \"nr\"")
                && out.code.contains("\"x-tag\": \"ok\""),
            "expected Zero-Context dynamic c.header, append, delete, c.newResponse, and ResponseInit 2nd-arg:\n{}",
            out.code
        );
    }

    #[test]
    fn round98_zero_context_if_else_and_not_found() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/role/:r", (c) => {
  const r = c.req.param("r");
  if (r === "admin") {
    return c.json({ ok: true, role: r });
  } else if (r === "guest") {
    return c.text("limited", 403);
  } else {
    return c.notFound();
  }
});

app.get("/hidden", (c) => c.notFound());

export default app;
"#;
        let out = compile_source(src, "r98.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("if (r === \"admin\")")
                && out.code.contains("if (r === \"guest\")")
                && out.code.contains("\"404 Not Found\""),
            "expected Zero-Context if/else if/else chain and c.notFound() inlining:\n{}",
            out.code
        );

        // When inlinable custom app.notFound() is registered, c.notFound() inlines the custom body (not hardcoded "404 Not Found").
        let src_custom = r#"
import { Hono } from "hono";
const app = new Hono();
app.notFound((c) => c.text("custom 404", 404));
app.get("/hidden", (c) => c.notFound());
export default app;
"#;
        let out_custom = compile_source(src_custom, "r98_custom.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out_custom.code.contains("class __PyrisContext")
                && out_custom.code.contains("\"custom 404\"")
                && !out_custom.code.contains("\"404 Not Found\""),
            "expected inlinable custom app.notFound() to inline directly:\n{}",
            out_custom.code
        );

        // When non-inlinable custom app.notFound() is registered, c.notFound() safely keeps delegation.
        let src_custom_fallback = r#"
import { Hono } from "hono";
const app = new Hono();
app.notFound((c) => c.text(String(c.get("missing")), 404));
app.get("/hidden", (c) => c.notFound());
export default app;
"#;
        let out_custom_fb =
            compile_source(src_custom_fallback, "r98_custom_fb.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_custom_fb.code.contains("c.notFound()"),
            "expected non-inlinable custom app.notFound() to keep c.notFound() delegation:\n{}",
            out_custom_fb.code
        );
    }

    #[test]
    fn round99_zero_context_switch_and_try_catch() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/op/:kind", (c) => {
  const kind = c.req.param("kind");
  switch (kind) {
    case "a":
    case "b":
      return c.json({ group: "ab", kind });
    case "c":
      return c.text("only-c", 201);
    default:
      return c.notFound();
  }
});

app.post("/parse", async (c) => {
  try {
    const { name } = await c.req.json();
    return c.json({ ok: true, name });
  } catch (err) {
    return c.json({ error: String(err) }, 400);
  }
});

app.get("/json-q", (c) => {
  const raw = c.req.query("v") ?? "";
  try {
    const parsed = JSON.parse(raw);
    return c.json({ parsed });
  } catch {
    return c.text("bad json", 400);
  }
});

export default app;
"#;
        let out = compile_source(src, "r99.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("if (kind === (\"a\") || kind === (\"b\"))")
                && out.code.contains("if (kind === (\"c\"))")
                && out.code.contains("let err; try {")
                && out.code.contains("try { const parsed = JSON.parse(raw);"),
            "expected Zero-Context switch and try/catch handler inlining:\n{}",
            out.code
        );
    }

    #[test]
    fn round100_zero_context_let_loops_and_stmt_lifting() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/sum/:n", (c) => {
  const n = Number(c.req.param("n"));
  let total = 0;
  for (let i = 1; i <= n; i++) {
    total += i;
  }
  return c.json({ n, total });
});

app.get("/items", (c) => {
  let limit = Number(c.req.query("limit") ?? "10");
  let label;
  if (limit > 50) limit = 50
  if (limit < 1) {
    limit = 1;
    label = "min";
  } else {
    label = "ok";
  }
  return c.json({ limit, label });
});

app.post("/filter", async (c) => {
  const body = await c.req.json();
  const out = [];
  for (const x of body.items) {
    if (x > 0) out.push(x * 2);
  }
  out.push(0);
  let k = out.length;
  while (k < 2) {
    out.push(-1);
    k++;
  }
  return c.json({ out });
});

export default app;
"#;
        let out = compile_source(src, "r100.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("let total = 0;")
                && out.code.contains("for (let i = 1; i <= n; i++)")
                && out.code.contains("let label;")
                && out.code.contains("if (limit > 50) limit = 50;")
                && out.code.contains("for (const x of body.items)")
                && out.code.contains("out.push(0);")
                && out.code.contains("while (k < 2)"),
            "expected Zero-Context let, loops, and statement lifting:\n{}",
            out.code
        );

        let fallback_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/hdrs", (c) => {
  for (const k of ["a", "b"]) {
    c.header("x-" + k, "1");
  }
  return c.text("ok");
});
export default app;
"#;
        let out_fb = compile_source(fallback_src, "r100_fb.ts", &CompileOptions::default()).unwrap();
        assert!(
            out_fb.code.contains("__PyrisContext"),
            "expected loop referencing `c` to safely fall back to __PyrisContext:\n{}",
            out_fb.code
        );
    }

    #[test]
    fn round101_zero_context_try_guard_switch_and_multi_stmt_if() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.post("/users", async (c) => {
  let body;
  try {
    body = await c.req.json();
  } catch (err) {
    const reason = String(err);
    return c.json({ error: "invalid json", reason }, 400);
  }
  if (!body || !body.name) {
    const field = "name";
    return c.json({ error: "missing " + field }, 422);
  }
  return c.json({ created: body.name }, 201);
});

app.get("/plan/:tier", (c) => {
  const tier = c.req.param("tier");
  let price = 0;
  switch (tier) {
    case "pro":
      price = 20;
      break;
    case "team":
      price = 50;
      break;
    default:
      price = 5;
  }
  return c.json({ tier, price });
});

app.get("/safe-json", (c) => {
  const raw = c.req.query("v") ?? "";
  let parsed = null;
  try {
    parsed = JSON.parse(raw);
  } catch {
    parsed = { fallback: true };
  }
  return c.json({ parsed });
});

export default app;
"#;
        let out = compile_source(src, "r101.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("try { body = await request.json(); } catch (err) { const reason = String(err);")
                && out.code.contains("if (!body || !body.name) { const field = \"name\";")
                && out.code.contains("switch (tier)")
                && out.code.contains("parsed = JSON.parse(raw);"),
            "expected Zero-Context guard try/catch, non-terminal switch, and multi-stmt early-return if:\n{}",
            out.code
        );
    }

    #[test]
    fn round102_zero_context_branch_local_headers_status_and_multi_stmt_branches() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/auth/:role", (c) => {
  const token = c.req.header("authorization");
  if (!token) {
    c.header("www-authenticate", "Bearer");
    return c.text("Unauthorized", 401);
  }
  const role = c.req.param("role");
  if (role === "admin") {
    c.header("x-role", "admin");
    const tag = "adm:" + token;
    return c.json({ ok: true, tag });
  } else {
    c.status(403);
    c.header("x-reason", "denied");
    return c.text("Forbidden");
  }
});

app.get("/sw/:kind", (c) => {
  const kind = c.req.param("kind");
  switch (kind) {
    case "a": {
      c.header("x-kind", "a");
      const v = 1;
      return c.json({ v });
    }
    case "b":
      c.status(201);
      return c.text("created");
    default:
      c.header("x-miss", "1");
      return c.notFound();
  }
});

export default app;
"#;
        let out = compile_source(src, "r102.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("\"www-authenticate\": \"Bearer\"")
                && out.code.contains("\"x-role\": \"admin\"")
                && out.code.contains("\"x-reason\": \"denied\"")
                && out.code.contains("\"x-kind\": \"a\"")
                && out.code.contains("\"x-miss\": \"1\""),
            "expected Zero-Context branch-local headers/status in if/else and switch:\n{}",
            out.code
        );
    }

    #[test]
    fn round103_zero_context_nested_ctx_rewriting_in_if_loops_and_try() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/inspect/:id", (c) => {
  const meta: Record<string, unknown> = { id: c.req.param("id") };
  if (c.req.query("debug") === "1") {
    meta.debug = true;
    meta.ua = c.req.header("user-agent") ?? "none";
  } else {
    meta.debug = false;
  }
  return c.json(meta);
});

app.get("/batch", async (c) => {
  const keys = ["a", "b", "c"];
  const vals = [];
  for (const k of keys) {
    vals.push(await c.env.KV.get(k));
  }
  return c.json({ vals });
});

app.post("/ingest/:id", async (c) => {
  let payload;
  try {
    payload = await c.req.json();
  } catch {
    payload = { fallback: c.req.param("id") };
  }
  return c.json({ payload });
});

export default app;
"#;
        let out = compile_source(src, "r103.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("if (__pyris_query(__url, __queryStart, \"debug\") === \"1\")")
                && out.code.contains("request.headers.get(\"user-agent\")")
                && out.code.contains("await env.KV.get(k)")
                && out.code.contains("payload = await request.json();"),
            "expected Zero-Context nested c.* rewriting in if/else, loops, and try/catch:\n{}",
            out.code
        );
    }

    #[test]
    fn round104_zero_context_dynamic_keys() {
        let src = r#"
import { Hono } from "hono";
import { getCookie } from "hono/cookie";

const app = new Hono();

app.get("/search", (c) => {
  const keys = ["q", "page"];
  const picked: Record<string, string | null> = {};
  for (const k of keys) {
    picked[k] = c.req.query(k) ?? null;
  }
  const status = c.req.query("filter[status]") ?? "all";
  const tagKey = "tag";
  const tags = c.req.queries(tagKey) ?? [];
  return c.json({ picked, status, tags });
});

app.get("/users/:org/:id", (c) => {
  const field = c.req.query("pick");
  const pickedParam = c.req.param(field);
  const hdrName = c.req.query("hdr");
  const hdrVal = c.req.header(hdrName);
  const ckName = c.req.query("ck");
  const ckVal = getCookie(c, ckName);
  return c.json({ pickedParam, hdrVal, ckVal });
});

export default app;
"#;
        let out = compile_source(src, "r104.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && !out.code.contains("hono/cookie")
                && out.code.contains("__pyris_q_dyn(")
                && out.code.contains("__pyris_qs_dyn(")
                && out.code.contains("__pyris_hdr(")
                && out.code.contains("__pyris_cookie_dyn(")
                && out.code.contains("\"filter[status]\""),
            "expected Zero-Context dynamic keys for query/queries/header/param/getCookie and special-char literal query keys:\n{}",
            out.code
        );
    }

    #[test]
    fn round105_zero_context_callbacks_dyn_status_and_headers() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.get("/kv-batch", async (c) => {
  const ids = (c.req.query("ids") ?? "a,b").split(",");
  const results = await Promise.all(
    ids.map(async (id) => {
      const val = await c.env.KV.get(id);
      return { id, val };
    })
  );
  return c.json({ results });
});

app.post("/transform", async (c) => {
  const body = await c.req.json();
  const tag = c.req.header("x-tag") ?? "default";
  const mapped = body.items.map(({ id, score }) => {
    const bonus = score > 10 ? 2 : 1;
    return { id, total: score * bonus, tag };
  });
  const ok = mapped.length > 0;
  const traceId = c.req.header("x-trace") ?? "none";
  return c.json({ mapped }, ok ? 200 : 400, { "x-trace": traceId, "cache-control": "no-store" });
});

app.get("/go", (c) => {
  const to = c.req.query("to") ?? "/";
  const perm = c.req.query("perm") === "1";
  return c.redirect(to, perm ? 301 : 302);
});

app.get("/init/:id", (c) => {
  const id = c.req.param("id");
  const code = id === "0" ? 404 : 200;
  return c.text(id, { status: code, headers: { "x-item-id": id } });
});

export default app;
"#;
        let out = compile_source(src, "r105.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("await env.KV.get(id)")
                && out.code.contains("status: ok ? 200 : 400")
                && out.code.contains("\"cache-control\": \"no-store\"")
                && out.code.contains("__r.headers.set(\"x-trace\", __hv0)")
                && out.code.contains("status: perm ? 301 : 302")
                && out.code.contains("status: code")
                && out.code.contains("__r.headers.set(\"x-item-id\", __hv0)"),
            "expected Zero-Context async/multi-stmt callbacks, dynamic status, and dynamic 3rd-arg headers:\n{}",
            out.code
        );
    }

    #[test]
    fn round106_zero_context_dyn_status_and_conditional_headers_cookies() {
        let src = r#"
import { Hono } from "hono";
import { setCookie, deleteCookie } from "hono/cookie";

const app = new Hono();

app.get("/dyn-status", (c) => {
  const code = c.req.query("err") === "1" ? 422 : 201;
  c.status(code);
  return c.json({ ok: code === 201 });
});

app.get("/items/:id", (c) => {
  const id = c.req.param("id");
  c.header("x-base", "keep");
  if (c.req.query("nocache") === "1") {
    c.status(202);
    c.header("cache-control", "no-store");
    setCookie(c, "seen", id, { path: "/" });
  } else {
    c.header("cache-control", "public, max-age=60");
    deleteCookie(c, "seen", { path: "/" });
  }
  if (c.req.query("debug") === "1") {
    c.header("x-debug", "on");
  }
  return c.json({ id });
});

export default app;
"#;
        let out = compile_source(src, "r106.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && !out.code.contains("hono/cookie")
                && out.code.contains("status: code")
                && out.code.contains("let __pyris_st0 = 200;")
                && out.code.contains("if (__pyris_chd")
                && out.code.contains("__r.headers.set(\"cache-control\", __pyris_chd")
                && out.code.contains("__r.headers.append(\"set-cookie\", __pyris_chd")
                && out.code.contains("__r.headers.set(\"x-debug\", __pyris_chd"),
            "expected Zero-Context dynamic c.status() and conditional c.header/c.status/setCookie/deleteCookie:\n{}",
            out.code
        );
    }

    #[test]
    fn round107_zero_context_handler_set_get_dyn_header_name_and_nested_wait_until() {
        let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.use("/ctx/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") || "public");
  await next();
});

app.get("/ctx/profile", (c) => {
  c.set("count", 1);
  c.set("count", c.get("count") + 1);
  if (c.req.query("admin") === "1") {
    c.set("role", "admin");
    c.set("tenant", c.get("tenant") + ":adm");
  } else {
    c.set("role", "member");
  }
  if (c.req.query("early") === "1") {
    c.set("role", "guest");
    return c.json({ role: c.var.role, tenant: c.get("tenant"), count: c.get("count") });
  }
  return c.json({ role: c.get("role"), vRole: c.var.role, tenant: c.get("tenant"), count: c.get("count") });
});

app.get("/dyn-hdr", (c) => {
  let k = c.req.query("k") || "x-custom";
  c.header(k, c.req.query("v") || "one");
  k = "x-mutated";
  c.header(k, "two", { append: true });
  if (c.req.query("extra") === "1") {
    c.header(c.req.query("ek") || "x-extra", "yes");
  }
  if (c.req.query("bg") === "1") {
    c.executionCtx.waitUntil(Promise.resolve("logged"));
  }
  return c.json({ ok: true }, 200, { "x-win": "arg" });
});

export default app;
"#;
        let out = compile_source(src, "r107.ts", &CompileOptions::default()).unwrap();
        assert!(
            !out.code.contains("__PyrisContext")
                && out.code.contains("let __pyris_cv")
                && out.code.contains("const __pyris_hk")
                && out.code.contains("__r.headers.set(__pyris_hk")
                && out.code.contains("__r.headers.append(__pyris_hk")
                && out.code.contains("__r.headers.set(__pyris_chk")
                && out.code.contains("executionCtx.waitUntil("),
            "expected Zero-Context handler c.set/c.get/c.var, dynamic c.header(dynName, ...), and nested waitUntil:\n{}",
            out.code
        );
    }

    #[test]
    fn round108_optimization_report_zero_context_and_fallback_reasons() {
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("/health", poweredBy());
app.get("/health", (c) => c.text("ok"));
app.get("/users/:id", async (c) => {
  const id = c.req.param("id");
  return c.json({ id });
});
app.get("/legacy", (c) => {
  c.res = new Response("raw");
  return c.res;
});

export default app;
"#;
        let out = compile_source(src, "r108.ts", &CompileOptions::default()).unwrap();
        assert_eq!(out.report.total_routes, 3);
        assert_eq!(out.report.zero_context_routes, 2);
        assert_eq!(out.report.context_fallback_routes, 1);
        assert_eq!(out.report.total_middlewares, 1);
        assert_eq!(out.report.fused_middlewares, 1);
        assert!(!out.report.context_eliminated);
        assert_eq!(out.report.pruned_imports, 1);
        assert_eq!(out.report.output_bytes, out.code.len());
        assert!(out.report.routes[0].zero_context);
        assert_eq!(out.report.routes[0].fused_middlewares, 1);
        assert!(out.report.routes[1].zero_context);
        assert!(out.report.routes[1].is_async);
        assert!(!out.report.routes[2].zero_context);
        assert!(
            out.report.routes[2]
                .fallback_reason
                .as_deref()
                .is_some_and(|r| r.contains("c.res")),
            "expected c.res fallback reason, got: {:?}",
            out.report.routes[2].fallback_reason
        );

        let pure_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/ping", (c) => c.text("pong"));
export default app;
"#;
        let pure_out = compile_source(pure_src, "r108_pure.ts", &CompileOptions::default()).unwrap();
        assert!(pure_out.report.context_eliminated);
        assert_eq!(pure_out.report.zero_context_routes, 1);
        assert_eq!(pure_out.report.context_fallback_routes, 0);
    }

    #[test]
    fn round110_cross_mw_c_get_custom_not_found_and_renderer_report() {
        // 1. Cross-middleware c.set -> c.get / c.var (including requestId + RBAC guard + intra-mw chain)
        let src = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";

const app = new Hono();

app.use("*", requestId());
app.use("/api/*", async (c, next) => {
  const role = c.req.header("x-role") || "guest";
  c.set("role", role);
  c.set("tag", c.get("role") + ":" + c.var.requestId);
  await next();
});
app.use("/api/admin/*", async (c, next) => {
  const r = c.get("role");
  if (r !== "admin") return c.text("Forbidden", 403);
  c.set("cleared", c.var.role + ":ok");
  await next();
});

app.get("/api/admin/stats", (c) => c.json({
  role: c.get("role"),
  tag: c.var.tag,
  cleared: c.get("cleared"),
}));

app.get(
  "/chain",
  async (c, next) => {
    c.set("step1", "ok");
    await next();
  },
  async (c, next) => {
    c.set("step2", c.get("step1") + "+2");
    await next();
  },
  (c) => c.text(String(c.get("step2"))),
);

app.notFound((c) => c.json({ custom: true, path: c.req.path }, 404));
app.get("/missing", (c) => {
  c.header("x-route", "yes");
  return c.notFound();
});

export default app;
"#;
        let out = compile_source(src, "r110.ts", &CompileOptions::default()).unwrap();
        assert_eq!(out.report.total_routes, 3);
        assert_eq!(out.report.zero_context_routes, 3, "report: {:?}\n{}", out.report, out.code);
        assert_eq!(out.report.fused_middlewares, 3);
        assert!(
            !out.code.contains("__PYRIS_MW_GET_"),
            "unresolved placeholder leaked into generated code:\n{}",
            out.code
        );

        // 2. OptimizationReport accurately reports jsxRenderer / setRenderer middlewares as fused
        let jsx_src = r#"
import { Hono } from "hono";
import { jsxRenderer } from "hono/jsx-renderer";

const app = new Hono();
app.use("/ssr/*", jsxRenderer(({ children }) => <html><body>{children}</body></html>));
app.use("/custom/*", async (c, next) => {
  c.setRenderer((content) => c.html(`<div>${content}</div>`));
  await next();
});
app.get("/ssr/home", (c) => c.render(<h1>Hi</h1>));
app.get("/custom/page", (c) => c.render("hello"));
export default app;
"#;
        let jsx_out = compile_source(jsx_src, "r110_jsx.tsx", &CompileOptions::default()).unwrap();
        assert_eq!(jsx_out.report.total_middlewares, 2);
        assert_eq!(jsx_out.report.fused_middlewares, 2, "report: {:?}", jsx_out.report);
        assert!(jsx_out.report.middlewares.iter().all(|m| m.fused));
        assert!(jsx_out.report.context_eliminated);
    }

    #[test]
    fn round111_dogfood_selective_module_scope_dead_mw_prune_and_chain_pool_soundness() {
        // 1. Cross-file app.route() with a local helper only wraps handlers referencing that helper,
        //    leaving independent routes Zero-Context, AND trailing middlewares registered after a
        //    terminating route handler are pruned from its chain.
        let base = std::env::temp_dir().join(format!(
            "pyris_r111_dogfood_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("routes")).unwrap();

        std::fs::write(
            base.join("routes/api.ts"),
            r#"import { Hono } from "hono";
import { getCookie, setCookie } from "hono/cookie";
const api = new Hono();
const localHelper = (x: string) => x.toUpperCase();
api.get("/fast/:id{[0-9]+}", (c) => c.json({ id: Number(c.req.param("id")) }));
api.get("/scoped", (c) => c.text(localHelper("hi")));
api.get("/session", (c) => {
  const sid = getCookie(c, "sid") ?? "none";
  setCookie(c, "sid", "abc", { httpOnly: true, path: "/" });
  setCookie(c, "theme", "dark", { path: "/" });
  return c.json({ sid });
});
export default api;
"#,
        )
        .unwrap();

        std::fs::write(
            base.join("routes/pages.tsx"),
            r#"import { Hono } from "hono";
import { jsxRenderer } from "hono/jsx-renderer";
const pages = new Hono();
pages.use("*", jsxRenderer(({ children }) => <html><body>{children}</body></html>));
pages.get("/", (c) => c.render(<h1>Home</h1>));
export default pages;
"#,
        )
        .unwrap();

        let entry = base.join("index.ts");
        std::fs::write(
            &entry,
            r#"import { Hono } from "hono";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import api from "./routes/api";
import pages from "./routes/pages";
const app = new Hono();
app.use("*", requestId());
app.use("/api/*", cors({ origin: "https://example.com", credentials: true }));
app.route("/api", api);
app.route("/", pages);
export default app;
"#,
        )
        .unwrap();

        let out = compile_file(&entry, &CompileOptions::default()).expect("compile failed");

        // `/api/fast/:id{[0-9]+}` and `/` must both be Zero-Context (trailing jsxRenderer pruned
        // from `/api/fast`, and `localHelper` didn't force `/api/fast` into ModuleScope).
        let fast_r = out
            .report
            .routes
            .iter()
            .find(|r| r.path == "/api/fast/:id{[0-9]+}")
            .expect("missing /api/fast route");
        assert!(fast_r.zero_context, "expected /api/fast to be Zero-Context: {fast_r:?}");

        let home_r = out
            .report
            .routes
            .iter()
            .find(|r| r.path == "/")
            .expect("missing / route");
        assert!(home_r.zero_context, "expected / to be Zero-Context: {home_r:?}");

        // Soundness: every `__m1___h_N` referenced in any `__CH_` array must have a declaration,
        // and if `getCookie(` appears in the generated output, `hono/cookie` import must be kept.
        if out.code.contains("getCookie(") {
            assert!(
                out.code.contains("from \"hono/cookie\""),
                "hono/cookie import was erroneously pruned while getCookie() is still called:\n{}",
                out.code
            );
        }
        for line in out.code.lines() {
            if let Some(rest) = line.strip_prefix("const __CH_") {
                if let Some(bracket) = rest.find('[') {
                    let inner = &rest[bracket + 1..rest.find(']').unwrap_or(rest.len())];
                    for id in inner.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let decl1 = format!("const {id} =");
                        let has_decl = out.code.contains(&decl1)
                            || out.code.contains(&format!("const [{id}]"))
                            || out.code.contains(&format!("const [{id},"))
                            || out.code.contains(&format!(", {id}]"))
                            || out.code.contains(&format!(", {id},"));
                        assert!(
                            has_decl,
                            "handler `{id}` referenced in `{line}` has no declaration!\n{}",
                            out.code
                        );
                    }
                }
            }
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn round112_dogfood_admin_dashboard_fixes() {
        let base = std::env::temp_dir().join("pyris_round112_admin_dogfood");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src/routes/admin")).unwrap();
        std::fs::create_dir_all(base.join("src/components")).unwrap();
        std::fs::create_dir_all(base.join("src/lib")).unwrap();
        std::fs::create_dir_all(base.join("dist")).unwrap();

        std::fs::write(
            base.join("src/lib/money.ts"),
            "export const formatYen = (n: number) => `¥${n}`;\n",
        )
        .unwrap();
        std::fs::write(
            base.join("src/components/ui.tsx"),
            r#"import type { FC } from "hono/jsx";
export const Sidebar: FC<{ active: string }> = ({ active }) => {
  const links = [
    { key: "overview", href: "/admin", label: "Overview" },
    { key: "settings", href: "/admin/settings", label: "Settings" },
  ];
  return (
    <nav>
      <ul>
        {links.map((l) => (
          <li class={l.key === active ? "active" : ""}>
            <a href={l.href}>{l.label}</a>
          </li>
        ))}
      </ul>
    </nav>
  );
};
"#,
        )
        .unwrap();
        std::fs::write(
            base.join("src/components/index.ts"),
            "export { Sidebar } from \"./ui\";\n",
        )
        .unwrap();
        std::fs::write(
            base.join("src/routes/admin/index.tsx"),
            r#"import { Hono } from "hono";
import { jsxRenderer } from "hono/jsx-renderer";
import { setCookie } from "hono/cookie";
import { Sidebar } from "../../components";
import { formatYen } from "../../lib/money";
const admin = new Hono();
admin.use("*", jsxRenderer(({ children }) => <html><body>{children}</body></html>));
admin.get("/", (c) => c.render(<Sidebar active="overview" />));
admin.get("/revenue", (c) => c.text(formatYen(9900)));
admin.post("/settings", async (c) => {
  const body = await c.req.parseBody();
  const theme = typeof body.theme === "string" ? body.theme : "light";
  setCookie(c, "admin_theme", theme, { path: "/admin", httpOnly: true });
  setCookie(c, "admin_updated", "1", { path: "/admin" });
  return c.redirect("/admin/settings", 303);
});
export default admin;
"#,
        )
        .unwrap();
        let entry = base.join("src/index.ts");
        std::fs::write(
            &entry,
            r#"import { Hono } from "hono";
import admin from "./routes/admin";
const app = new Hono();
app.route("/admin", admin);
export default app;
"#,
        )
        .unwrap();

        let opts = CompileOptions {
            out_dir: Some(base.join("dist")),
            ..Default::default()
        };
        let out = compile_file(&entry, &opts).expect("compile failed");

        // 1. Dynamic JSX attribute (`href={l.href}`) in barrel component compiles to Zero-Context via `__pyris_hattr`
        //    and prunes the `../../components` import completely.
        let admin_get = out
            .report
            .routes
            .iter()
            .find(|r| r.method == "GET" && r.path == "/admin")
            .expect("missing GET /admin");
        assert!(admin_get.zero_context, "expected GET /admin to be Zero-Context: {admin_get:?}");
        assert!(out.code.contains("function __pyris_hattr("), "expected __pyris_hattr helper:\n{}", out.code);
        assert!(!out.code.contains("components"), "expected pruned components import:\n{}", out.code);

        // 2. Non-JSX relative passthrough import from nested sub-app is rewritten relative to `out_dir`
        //    with concrete `.ts` extension resolved for Node.js/Deno ESM compatibility (`../src/lib/money.ts`).
        assert!(
            out.code.contains("from \"../src/lib/money.ts\""),
            "expected rewritten relative import `../src/lib/money.ts`:\n{}",
            out.code
        );

        // 3. `POST /admin/settings` (parseBody + dynamic & static setCookie + static redirect) is Zero-Context
        //    and preserves exact source-order of Set-Cookie headers (`admin_theme` before `admin_updated`).
        let admin_post = out
            .report
            .routes
            .iter()
            .find(|r| r.method == "POST" && r.path == "/admin/settings")
            .expect("missing POST /admin/settings");
        assert!(admin_post.zero_context, "expected POST /admin/settings to be Zero-Context: {admin_post:?}");
        let idx_theme = out.code.find("admin_theme").expect("missing admin_theme cookie");
        let idx_updated = out.code.find("admin_updated").expect("missing admin_updated cookie");
        assert!(
            idx_theme < idx_updated,
            "expected `admin_theme` Set-Cookie to be emitted before `admin_updated`:\n{}",
            out.code
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn round113_dogfood_saas_basepath_404_params_except_and_tdz() {
        // 1. Chained `new Hono().basePath("/v2")` + `timing()` + `prettyJSON()` + parameterized 404 mw
        let src = r#"
import { Hono } from "hono";
import { timing } from "hono/timing";
import { prettyJSON } from "hono/pretty-json";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono().basePath("/v2");
app.use("*", timing());
app.use("*", prettyJSON());
app.use("/tenants/:tenantId/*", bearerAuth({ token: "secret" }));
app.get("/health", (c) => c.json({ ok: true }));
app.get("/tenants/:tenantId/profile", (c) => c.json({ id: c.req.param("tenantId") }));
export default app;
"#;
        let out = compile_source(src, "index.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.report.routes.iter().any(|r| r.path == "/v2/health"),
            "expected chained basePath `/v2/health`: {:?}",
            out.report.routes
        );
        assert!(
            out.report
                .routes
                .iter()
                .any(|r| r.path == "/v2/tenants/:tenantId/profile"),
            "expected chained basePath `/v2/tenants/:tenantId/profile`: {:?}",
            out.report.routes
        );
        // Parameterized 404 middleware must use regex `.exec(pathname)` and populate `__nfParams`,
        // NEVER a literal `pathname.startsWith("/v2/tenants/:tenantId/")`.
        assert!(
            !out.code.contains("\"/v2/tenants/:tenantId/\""),
            "parameterized 404 middleware must not use literal startsWith:\n{}",
            out.code
        );
        assert!(
            out.code.contains("__nfParams") && out.code.contains("[\"tenantId\"]"),
            "expected parameterized 404 middleware to extract tenantId into __nfParams:\n{}",
            out.code
        );
        // `timing()` + `prettyJSON()` now fuses Zero-Context with onion post-phase composition.
        let health = out
            .report
            .routes
            .iter()
            .find(|r| r.path == "/v2/health")
            .unwrap();
        assert!(
            health.zero_context && health.fallback_reason.is_none(),
            "expected `/v2/health` with timing + prettyJSON to fuse Zero-Context: {health:?}"
        );

        // Excluded post-response combination (`cache` + `prettyJSON`) must still report clear conflict reason.
        let conflict_src = r#"
import { Hono } from "hono";
import { cache } from "hono/cache";
import { prettyJSON } from "hono/pretty-json";
const app = new Hono();
app.use("*", cache({ cacheName: "c1" }));
app.use("*", prettyJSON());
app.get("/cached", (c) => c.json({ ok: true }));
export default app;
"#;
        let conflict_out =
            compile_source(conflict_src, "conflict.ts", &CompileOptions::default()).unwrap();
        assert_eq!(
            conflict_out.report.routes[0].fallback_reason.as_deref(),
            Some("middleware combination requires runtime Context composition"),
            "unexpected conflict fallback_reason: {:?}",
            conflict_out.report.routes[0]
        );

        // 2. Chained `factory.createApp().basePath("/v3")` + RPC client generation
        let factory_src = r#"
import { createFactory } from "hono/factory";
const factory = createFactory();
const app = factory.createApp().basePath("/v3");
app.get("/ping", (c) => c.json({ pong: true }));
export default app;
"#;
        let factory_out =
            compile_source(factory_src, "factory.ts", &CompileOptions::default()).unwrap();
        assert!(
            factory_out.report.routes.iter().any(|r| r.path == "/v3/ping"),
            "expected factory.createApp().basePath(\"/v3\") route: {:?}",
            factory_out.report.routes
        );
        let client_out = generate_client_source(factory_src, "factory.ts").unwrap();
        assert!(
            client_out.code.contains("v3:") && client_out.code.contains("ping:"),
            "expected RPC client to include basePath `v3.ping`:\n{}",
            client_out.code
        );

        // 3. `except()` in 404 fallback & `methodOverride({ app })` hoisting (no TDZ ReferenceError)
        let extra_src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { methodOverride } from "hono/method-override";

const app = new Hono();
app.use("/api/*", except("/api/public", bearerAuth({ token: "s" })));
app.use("/forms/*", methodOverride({ app }));
app.use("/forms/*", async (c, next) => { console.log(c.req.path); await next(); });
app.get("/api/public", (c) => c.json({ public: true }));
app.delete("/forms/item/:id", (c) => c.json({ deleted: c.req.param("id") }));
export default app;
"#;
        let extra_out =
            compile_source(extra_src, "extra.ts", &CompileOptions::default()).unwrap();
        let app_decl_pos = extra_out
            .code
            .find("const app = {")
            .expect("missing hoisted `const app = {`");
        let mo_pos = extra_out
            .code
            .find("= methodOverride(")
            .expect("missing `= methodOverride(`");
        assert!(
            app_decl_pos < mo_pos,
            "expected `const app = {{ ... }}` to be hoisted before `methodOverride({{ app }})`:\n{}",
            extra_out.code
        );
        assert!(
            extra_out.code.contains("!(pathname === \"/api/public\")"),
            "expected 404 fallback to guard `except(\"/api/public\", ...)`:\n{}",
            extra_out.code
        );
    }

    #[test]
    fn round114_dogfood_shop_query_start_and_set_res_parity() {
        // 1. Merged same-path `next()` route whose first handler reads `c.req.query(...)`
        //    must declare `const __queryStart = ...` (never `ReferenceError: __queryStart is not defined`).
        let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/api/ab", async (c, next) => {
  c.set("abGroup", c.req.query("force") ?? "B");
  c.header("x-ab-middleware", "1");
  await next();
});
app.get("/api/ab", (c) => c.json({ group: c.get("abGroup") }));
export default app;
"#;
        let out = compile_source(src, "ab.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.code.contains("__queryStart"),
            "expected fused query helper using __queryStart:\n{}",
            out.code
        );
        assert!(
            out.code.contains("const __queryStart ="),
            "expected `const __queryStart =` declaration whenever __queryStart is referenced:\n{}",
            out.code
        );

        // 2. `set res(val)` must match Hono v5 (`context.ts`): merge only existing `this._res.headers`,
        //    NOT `this._headers` (so `onError` returning `err.getResponse()` matches Hono v5).
        let err_src = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
import { timeout } from "hono/timeout";
import { HTTPException } from "hono/http-exception";
const app = new Hono();
app.use("*", requestId());
app.use("/slow/*", timeout(40));
app.get("/slow/report", async (c) => c.json({ ok: true }));
app.onError((err, c) => err instanceof HTTPException ? err.getResponse() : c.text("err", 500));
export default app;
"#;
        let err_out = compile_source(err_src, "err.ts", &CompileOptions::default()).unwrap();
        let set_res_start = err_out
            .code
            .find("set res(val)")
            .expect("expected `set res(val)` in fallback runtime");
        let set_res_body = &err_out.code[set_res_start..set_res_start + 260];
        assert!(
            !set_res_body.contains("this._headers"),
            "`set res(val)` should not merge `this._headers` (Hono v5 parity):\n{set_res_body}"
        );
    }

    #[test]
    fn round115_explain_same_path_fallthrough_post_mw_fusion_and_rel_deps() {
        // 1. Static & dynamic same-path `next()` fallthrough routes must report `[ZERO-CTX]`,
        //    prune fused handlers (and unreachable trailing handlers), and eliminate `__PyrisContext`.
        let fallthrough_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/api/ab", async (c, next) => {
  c.set("abGroup", c.req.query("force") ?? "B");
  c.header("x-ab-mw", "1");
  await next();
});
app.get("/api/ab", (c) => c.json({ group: c.get("abGroup") }));
app.get("/api/ab", (c) => c.json({ dead: true }));

app.get("/items/:id", async (c, next) => {
  c.set("itemTag", "tag-" + c.req.param("id"));
  await next();
});
app.get("/items/:id", (c) => c.json({ id: c.req.param("id"), tag: c.get("itemTag") }));
export default app;
"#;
        let ft_out =
            compile_source(fallthrough_src, "fallthrough.ts", &CompileOptions::default()).unwrap();
        assert_eq!(ft_out.report.context_fallback_routes, 0);
        assert_eq!(ft_out.report.zero_context_routes, ft_out.report.total_routes);
        assert!(
            ft_out.report.context_eliminated,
            "expected context_eliminated=true when all same-path fallthrough routes fuse:\n{}",
            ft_out.code
        );
        assert!(
            !ft_out.code.contains("class __PyrisContext"),
            "expected __PyrisContext to be eliminated:\n{}",
            ft_out.code
        );
        assert!(
            !ft_out.code.contains("const __h_"),
            "expected all fused/dead same-path handlers to be pruned:\n{}",
            ft_out.code
        );
        assert!(
            ft_out.report.routes.iter().all(|r| r.zero_context && r.fallback_reason.is_none()),
            "expected every RouteReport entry to be zero_context=true: {:?}",
            ft_out.report.routes
        );

        // 2. `app.all("/x", mw)` + `app.get("/x", h)` must report `GET /x` as zero_context=true
        //    while keeping `ALL /x` as fallback (because non-GET `default:` falls back to `mw`).
        let all_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.all("/x", async (c, next) => {
  c.header("x-all", "1");
  await next();
});
app.get("/x", (c) => c.text("ok"));
export default app;
"#;
        let all_out = compile_source(all_src, "all.ts", &CompileOptions::default()).unwrap();
        let all_route = all_out
            .report
            .routes
            .iter()
            .find(|r| r.method == "ALL")
            .expect("missing ALL /x route report");
        let get_route = all_out
            .report
            .routes
            .iter()
            .find(|r| r.method == "GET")
            .expect("missing GET /x route report");
        assert!(get_route.zero_context, "expected GET /x to fuse zero-context: {get_route:?}");
        assert!(
            !all_route.zero_context,
            "expected ALL /x to stay fallback for non-GET methods: {all_route:?}"
        );
        assert!(
            all_out.code.contains("const __h_0"),
            "expected ALL /x handler to be retained for non-GET default branch:\n{}",
            all_out.code
        );

        // 3. Post-response middleware combinations (`timing + prettyJSON`, `logger + etag`,
        //    `prettyJSON + etag`, `compress + etag`) fuse Zero-Context without `__q` undefined bugs.
        let combo_src = r#"
import { Hono } from "hono";
import { timing } from "hono/timing";
import { prettyJSON } from "hono/pretty-json";
import { logger } from "hono/logger";
import { etag } from "hono/etag";
import { compress } from "hono/compress";

const app = new Hono();
app.use("/tp/*", timing());
app.use("/tp/*", prettyJSON());
app.get("/tp/data", (c) => c.json({ a: 1, q: c.req.query("filter") ?? "none" }));

app.use("/le/*", logger());
app.use("/le/*", etag());
app.get("/le/item", (c) => c.json({ id: 42 }));

app.use("/pe/*", prettyJSON());
app.use("/pe/*", etag());
app.get("/pe/doc", (c) => c.json({ ok: true }));

app.use("/ce/*", compress());
app.use("/ce/*", etag());
app.get("/ce/payload", (c) => c.text("hello".repeat(300)));

export default app;
"#;
        let combo_out = compile_source(combo_src, "combo.ts", &CompileOptions::default()).unwrap();
        assert_eq!(
            combo_out.report.context_fallback_routes, 0,
            "expected all post-response middleware combinations to fuse Zero-Context: {:?}",
            combo_out.report.routes
        );
        assert_eq!(combo_out.report.zero_context_routes, 4);
        assert!(combo_out.code.contains("const __queryStart ="));
        assert!(
            !combo_out.code.contains("__q !=="),
            "must never emit undeclared `__q` when `__queryStart` is active:\n{}",
            combo_out.code
        );

        let pe_only_src = r#"
import { Hono } from "hono";
import { prettyJSON } from "hono/pretty-json";
import { etag } from "hono/etag";
const app = new Hono();
app.use("*", prettyJSON());
app.use("*", etag());
app.get("/doc", (c) => c.json({ ok: true, q: c.req.query("x") ?? "" }));
export default app;
"#;
        let pe_only_out =
            compile_source(pe_only_src, "pe_only.ts", &CompileOptions::default()).unwrap();
        assert!(pe_only_out.report.context_eliminated);
        assert!(!pe_only_out.code.contains("class __PyrisContext"));

        // Interleaved guard (`logger -> bearerAuth -> etag`) must reject Zero-Context fusion
        // so unauthorized requests are still logged as 401 by outer `logger()`.
        let interleaved_src = r#"
import { Hono } from "hono";
import { logger } from "hono/logger";
import { bearerAuth } from "hono/bearer-auth";
import { etag } from "hono/etag";
const app = new Hono();
app.use("*", logger());
app.use("*", bearerAuth({ token: "secret" }));
app.use("*", etag());
app.get("/sec", (c) => c.json({ ok: true }));
export default app;
"#;
        let interleaved_out =
            compile_source(interleaved_src, "interleaved.ts", &CompileOptions::default()).unwrap();
        assert_eq!(
            interleaved_out.report.routes[0].fallback_reason.as_deref(),
            Some("middleware combination requires runtime Context composition")
        );

        // 4. Transitive non-inlined relative TS utility imports & re-exports are tracked in `dependencies`.
        let tmp_dir = std::env::temp_dir().join(format!(
            "pyris_round115_deps_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(tmp_dir.join("lib")).unwrap();
        std::fs::write(
            tmp_dir.join("lib/constants.ts"),
            "export const BANNER = 'pyris-v1';\n",
        )
        .unwrap();
        std::fs::write(
            tmp_dir.join("lib/helper.ts"),
            "export { BANNER } from './constants';\nexport function formatBanner(x: string) { return x; }\n",
        )
        .unwrap();
        let entry_file = tmp_dir.join("index.ts");
        std::fs::write(
            &entry_file,
            "import { Hono } from 'hono';\nimport { BANNER, formatBanner } from './lib/helper';\nconst app = new Hono();\napp.get('/', (c) => c.text(formatBanner(BANNER)));\nexport default app;\n",
        )
        .unwrap();
        let proj_out = compile_file(&entry_file, &CompileOptions::default()).unwrap();
        let dep_names: Vec<String> = proj_out
            .dependencies
            .iter()
            .filter_map(|p| p.file_name().and_then(|s| s.to_str()).map(|s| s.to_string()))
            .collect();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert!(
            dep_names.iter().any(|n| n == "helper.ts")
                && dep_names.iter().any(|n| n == "constants.ts"),
            "expected transitive passthrough TS files in dependencies, got: {dep_names:?}"
        );
    }

    #[test]
    fn round116_v1_1_callback_official_mws_and_custom_post_next_zero_context() {
        let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
import { csrf } from "hono/csrf";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";

async function checkApiToken(tok: string) {
  return tok === "tok-live";
}

const auditEvents: string[] = [];

const app = new Hono();

app.use(
  "*",
  cors({
    origin: (origin, c) =>
      origin.endsWith(".example.com") ? origin : (c.req.header("x-default-origin") ?? null),
    credentials: true,
  })
);

app.use("*", async (c, next) => {
  const t0 = performance.now();
  const traceId = c.req.header("x-trace-id") ?? "anon";
  c.set("traceId", traceId);
  await next();
  const elapsed = Math.max(0, Math.round(performance.now() - t0));
  c.header("X-Response-Time", `${elapsed}ms`);
  c.header("X-Trace-Status", `${traceId}:${c.res.status}`);
  if (!c.res.ok) {
    c.header("X-Audit-Warn", "non-2xx", { append: true });
  }
  auditEvents.push(`${c.req.method}:${c.req.path}:${c.res.status}`);
});

app.use(
  "/api/*",
  bearerAuth({
    verifyToken: async (token, c) => {
      const ok = await checkApiToken(token);
      return ok && c.req.header("x-client") !== "banned";
    },
  })
);

app.use(
  "/admin/*",
  basicAuth({
    realm: "Admin Area",
    verifyUser: (username, password, c) => {
      if (username !== "root" || password !== (c.req.header("x-admin-pw") ?? "s3cr3t")) {
        return false;
      }
      c.set("adminUser", username);
      return true;
    },
  })
);

app.use(
  "/form/*",
  csrf({
    origin: (origin) => origin === "https://portal.example.com",
    secFetchSite: (sfs) => sfs === "same-origin",
  })
);

app.get("/api/profile", (c) => c.json({ ok: true, trace: c.get("traceId") }));
app.get("/admin/dashboard", (c) => c.json({ admin: c.get("adminUser"), trace: c.get("traceId") }));
app.post("/form/submit", (c) => c.json({ submitted: true }));

export default app;
"#;
        let out = compile_source(src, "v1_1.ts", &CompileOptions::default()).unwrap();
        assert_eq!(
            out.report.context_fallback_routes, 0,
            "expected 0 fallback routes:\n{:#?}\n{}",
            out.report, out.code
        );
        assert_eq!(
            out.report.fused_middlewares, out.report.total_middlewares,
            "expected 100% fused middlewares:\n{:#?}",
            out.report
        );
        assert!(
            out.report.context_eliminated && !out.code.contains("class __PyrisContext"),
            "expected __PyrisContext to be 100% eliminated:\n{}",
            out.code
        );
        for pruned_mod in [
            "hono/cors",
            "hono/csrf",
            "hono/bearer-auth",
            "hono/basic-auth",
        ] {
            assert!(
                !out.code.contains(pruned_mod),
                "expected `{pruned_mod}` import to be pruned:\n{}",
                out.code
            );
        }
    }

    #[test]
    fn factory_cycle1_zval_header_case_map_and_400_outer_headers() {
        // Zero-Context `zValidator("header", schema)` maps lowercase Fetch headers to mixed-case
        // Zod keys (both inline zero-dict object literal and WeakMap-cached `__pyris_zval_hdr`),
        // and preserves outer `cors()` / `requestId()` headers on 400 validation short-circuits.
        let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const NamedMixedHdr = z
  .object({ "X-Api-Key": z.string().min(4) })
  .transform((v) => ({ key: v["X-Api-Key"] }));

const app = new Hono();
app.use("*", requestId());
app.use("*", cors({ origin: "https://app.example.com", credentials: true }));

app.get(
  "/inline",
  zValidator("header", z.object({ "X-Tenant-Id": z.string() })),
  (c) => c.json({ tenant: c.req.valid("header")["X-Tenant-Id"] })
);
app.get("/named", zValidator("header", NamedMixedHdr), (c) => c.json(c.req.valid("header")));

export default app;
"#;
        let out = compile_source(src, "zval_hdr.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.report.context_eliminated && !out.code.contains("class __PyrisContext"),
            "expected 100% Zero-Context output:\n{}",
            out.code
        );
        assert!(
            out.code.contains("\"X-Tenant-Id\": request.headers.get(\"x-tenant-id\") ?? void 0"),
            "expected inline z.object header fast path:\n{}",
            out.code
        );
        assert!(
            out.code.contains("__pyris_zval_hdr(request, NamedMixedHdr)")
                && out.code.contains("function __pyris_zval_hdr("),
            "expected WeakMap-cached __pyris_zval_hdr helper for named mixed-case schema:\n{}",
            out.code
        );
    }

    #[test]
    fn factory_cycle1_barrel_subapp_reexports_and_watch_deps() {
        // Multi-file barrel re-exports (`export { a as b } from`, `export { default as c } from`,
        // `export * from`, and `import x; export { x }`) resolve cleanly in `compile_file`
        // and record intermediate barrel files in `dependencies`.
        let tmp = std::env::temp_dir().join(format!(
            "pyris_barrel_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("routes")).unwrap();
        std::fs::write(
            tmp.join("routes/leaf.ts"),
            r#"
import { Hono } from "hono";
export const itemsApp = new Hono().get("/:id", (c) => c.json({ id: c.req.param("id") }));
export const metaApp = new Hono().get("/", (c) => c.json({ ok: true }));
const defApp = new Hono().get("/ping", (c) => c.text("pong"));
export default defApp;
"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("routes/index.ts"),
            r#"
export { itemsApp as itemsRouter, default as pingRouter } from "./leaf";
export * from "./leaf";
"#,
        )
        .unwrap();
        let entry_path = tmp.join("app.ts");
        std::fs::write(
            &entry_path,
            r#"
import { Hono } from "hono";
import { itemsRouter, metaApp, pingRouter } from "./routes";
const app = new Hono();
app.route("/items", itemsRouter);
app.route("/meta", metaApp);
app.route("/health", pingRouter);
export default app;
"#,
        )
        .unwrap();
        let compiled = compile_file(&entry_path, &CompileOptions::default()).unwrap();
        assert_eq!(compiled.report.total_routes, 3);
        assert_eq!(compiled.report.context_fallback_routes, 0);
        assert!(
            compiled
                .dependencies
                .iter()
                .any(|p| p.ends_with("routes/index.ts")),
            "expected traversed barrel file in watch dependencies: {:?}",
            compiled.dependencies
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn factory_cycle2_subrouter_onerror_boundaries_and_tree_shaking() {
        // 1. Sub-router without `sub.onError` emits ZERO `__pyris_wrap_err` helper overhead
        let clean_src = r#"
import { Hono } from "hono";
const sub = new Hono().get("/ok", (c) => c.json({ ok: true }));
const app = new Hono().route("/sub", sub);
export default app;
"#;
        let clean_out = compile_source(clean_src, "clean_sub.ts", &CompileOptions::default()).unwrap();
        assert!(
            clean_out.report.context_eliminated && !clean_out.code.contains("__pyris_wrap_err"),
            "expected zero __pyris_wrap_err overhead when subApp has no onError:\n{}",
            clean_out.code
        );

        // 2. Multi-file nested sub-routers with custom `onError` + local ModuleScope bindings
        let tmp = std::env::temp_dir().join(format!("pyris_suberr_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("sub.ts"),
            r#"
import { Hono } from "hono";
const PREFIX = "sub-scoped";
const sub = new Hono();
sub.onError((err, c) => c.json({ layer: PREFIX, msg: err.message }, 502));
sub.get("/boom", () => { throw new Error("kaboom"); });
export default sub;
"#,
        )
        .unwrap();
        let entry = tmp.join("index.ts");
        std::fs::write(
            &entry,
            r#"
import { Hono } from "hono";
import sub from "./sub";
const app = new Hono();
app.onError((err, c) => c.json({ layer: "root", msg: err.message }, 500));
app.route("/sub", sub);
export default app;
"#,
        )
        .unwrap();
        let compiled = compile_file(&entry, &CompileOptions::default()).unwrap();
        assert!(
            compiled.code.contains("function __pyris_wrap_err(")
                && compiled.code.contains("__pyris_wrap_err("),
            "expected __pyris_wrap_err wrapper for sub-app with custom onError:\n{}",
            compiled.code
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn factory_cycle2_create_factory_init_app_multi_instance_and_forms() {
        let src = r#"
import { createFactory, Factory } from "hono/factory";

const arrowExprFactory = createFactory({
  defaultAppOptions: { strict: false },
  initApp: (a) => a.use("*", async (c, next) => {
    c.set("region", "ap-northeast-1");
    await next();
    c.header("X-Region", "ap-northeast-1");
  }),
});

const fnExprFactory = new Factory({
  initApp: function (instance) {
    instance.use("*", async (c, next) => {
      await next();
      c.header("X-Fn-Factory", "1");
    });
  },
});

const sub = fnExprFactory.createApp({ strict: true });
sub.get("/leaf", (c) => c.json({ leaf: true, r: c.get("region") }));

const app = arrowExprFactory.createApp();
app.route("/sub", sub);
app.get("/root", (c) => c.json({ root: true, r: c.get("region") }));

export default app;
"#;
        let out = compile_source(src, "factory_init.ts", &CompileOptions::default()).unwrap();
        assert!(
            out.report.context_eliminated
                && !out.code.contains("\"hono/factory\"")
                && !out.code.contains("class __PyrisContext")
                && out.code.contains("x-region")
                && out.code.contains("x-fn-factory"),
            "expected 100% Zero-Context fusion across expression-arrow and function-expression initApp:\n{}",
            out.code
        );
    }
}
