use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn dynamic_fallback_excludes_scoped_middlewares_from_global_mw_list() {
    let src = r#"
import { Hono } from "hono";

const app = new Hono();
app.use("/admin/*", async (c, next) => {
  (globalThis as any).__seen = c.req.path;
  await next();
});
for (const p of ["/dyn"]) {
  app.get(p, (c) => c.text("dyn"));
}
export default app;
"#;
    let out = compile_source(src, "dyn_scoped.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.code.contains("__pyris_dyn.dispatch(method, pathname, __dynC, false, [])"),
        "scoped `/admin/*` middleware must NOT be passed as a global middleware to __pyris_dyn.dispatch:\n{}",
        out.code
    );
}

#[test]
fn strictly_nested_unfused_404_middlewares_emit_nested_if_chain() {
    let src = r#"
import { Hono } from "hono";

const audit1 = (c: any) => c.header("x-a1", "1");
const audit2 = (c: any) => c.header("x-a2", "1");
const app = new Hono();
app.use("/api/*", async (c, next) => {
  audit1(c);
  await next();
});
app.use("/api/v1/*", async (c, next) => {
  audit2(c);
  await next();
});
app.get("/api/v1/ok", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "nested_404.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.code.contains(
            r#"if (pathname === "/api" || pathname.startsWith("/api/")) { if (pathname === "/api/v1" || pathname.startsWith("/api/v1/"))"#
        ),
        "strictly nested `/api/*` -> `/api/v1/*` unfused 404 middlewares must emit a nested if chain:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("const __nfMws = ["),
        "strictly nested 404 chain must avoid allocating __nfMws:\n{}",
        out.code
    );
}

#[test]
fn scoped_logger_middleware_does_not_become_global_404_logger() {
    let src = r#"
import { Hono } from "hono";
import { logger } from "hono/logger";

const app = new Hono();
app.use("/scoped/*", logger());
app.get("/scoped/ok", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "scoped_logger_404.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "scoped logger should fuse Zero-Context:\n{}",
        out.code
    );
    let after_get = out
        .code
        .split("return __lr; }\n    }\n")
        .nth(1)
        .expect("expected 404 section after GET block");
    assert!(
        after_get.contains(r#"if (pathname === "/scoped" || pathname.startsWith("/scoped/"))"#),
        "scoped logger on 404 path must be gated by `/scoped` prefix check:\n{after_get}"
    );
    assert!(
        after_get
            .trim_start()
            .starts_with(r#"if (pathname === "/scoped" || pathname.startsWith("/scoped/"))"#),
        "scoped logger must NOT log unconditionally before the `/scoped` prefix check on 404:\n{after_get}"
    );
    assert!(
        after_get.contains("    return new Response(\"404 Not Found\", __NOT_FOUND_404);\n"),
        "unmatched non-/scoped 404 path must return plain 404 without logging:\n{after_get}"
    );
}
