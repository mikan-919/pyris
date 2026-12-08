//! Core compiler library for Pyris.
//!
//! Parses Hono-compatible TypeScript/JavaScript route definitions with `oxc`,
//! builds a static route IR, and emits pre-compiled ESM `fetch` dispatch handlers.

pub mod analyzer;
pub mod codegen;
pub mod diagnostics;
pub mod ir;
pub mod path;
pub mod project;
pub mod trie;

use std::path::Path;

use diagnostics::{Diagnostic, Severity};

/// Compilation options for Pyris.
#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
    /// Treat warnings (such as dynamic fallback patterns) as hard errors.
    pub strict: bool,
}

/// Output produced by the Pyris compiler.
#[derive(Debug, Clone)]
pub struct CompileOutput {
    pub code: String,
    pub app: ir::AppIR,
    pub diagnostics: Vec<Diagnostic>,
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

    let code = codegen::generate_esm(&analyzed.app);

    Ok(CompileOutput {
        code,
        app: analyzed.app,
        diagnostics: analyzed.diagnostics,
    })
}

/// Compile a TypeScript or JavaScript entry file, resolving cross-file `app.route()` imports.
pub fn compile_file(
    entry_path: &Path,
    options: &CompileOptions,
) -> Result<CompileOutput, Vec<Diagnostic>> {
    let analyzed = project::analyze_project(entry_path)?;

    let has_errors = analyzed
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error || (options.strict && d.severity == Severity::Warning));
    if has_errors {
        return Err(analyzed.diagnostics);
    }

    let code = codegen::generate_esm(&analyzed.app);

    Ok(CompileOutput {
        code,
        app: analyzed.app,
        diagnostics: analyzed.diagnostics,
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
        assert!(out.code.contains("case \"/\":"));
        assert!(out.code.contains("__re_0.test(__s1)"));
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
        let non_strict = compile_source(src, "dyn.ts", &CompileOptions { strict: false }).unwrap();
        assert!(non_strict.diagnostics.iter().any(|d| d.code == "W001"));
        assert!(non_strict.code.contains("__PyrisFallbackRouter"));

        let strict_err = compile_source(src, "dyn.ts", &CompileOptions { strict: true });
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
}
