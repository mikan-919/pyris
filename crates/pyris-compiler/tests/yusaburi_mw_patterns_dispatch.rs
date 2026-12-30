//! Cycle 60 (@yusaburi seismic audit): Targeted boundary oracle tests for
//! `codegen/middleware_patterns.rs`, `codegen/inliner_resp.rs`, and `codegen/dispatch_chain.rs`.

use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn custom_mw_destructuring_shadowing_next_falls_back_safely() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  if (c.req.header("x-shadow")) {
    const { next } = { next: "shadowed" };
    return c.text(next);
  }
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "c60_shadow_next.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "destructuring binding shadowing `next` in custom middleware must fall back safely:\n{}",
        out.code
    );
}

#[test]
fn custom_mw_destructuring_shadowing_outer_binding_falls_back_safely() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  const tag = "outer";
  if (c.req.header("x-inner")) {
    const { tag } = { tag: "inner" };
    return c.text(tag);
  }
  c.header("x-tag", tag);
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "c60_shadow_outer.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "destructuring binding shadowing an outer pre-next binding must fall back safely:\n{}",
        out.code
    );
}

#[test]
fn custom_mw_destructuring_duplicate_binding_name_falls_back_safely() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  if (c.req.header("x-dup")) {
    const { x: dup, y: dup } = { x: "1", y: "2" };
    return c.text(dup);
  }
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "c60_dup_binding.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "duplicate binding name inside custom middleware destructuring pattern must fall back safely:\n{}",
        out.code
    );
}
