use pyris_compiler::{compile_source, CompileOptions};

#[test]
fn yusaburi_c92_outer_same_mw_static_then_dyn_header_preserved_on_inner_guard() {
    // Kills mut-014 (dispatch_return.rs:831): `outer_mws[oi + 1..]` mutated to `outer_mws[oi + 0..]`
    // When the same outer middleware sets static `X-Trace` and then overwrites it with dynamic `X-Trace`,
    // an inner early-return guard must still emit the dynamic `X-Trace` (not treat `outer_mws[oi]` as a later override).
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  c.header("X-Trace", "init");
  c.header("X-Trace", c.req.header("x-id") ?? "none");
  await next();
});
app.use("*", async (c, next) => {
  if (!c.req.header("x-ok")) {
    return c.text("denied", 403);
  }
  await next();
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "app.ts", &CompileOptions::default()).expect("compile");
    assert_eq!(
        out.report.zero_context_routes, 1,
        "expected Zero-Context fusion for /ok, got:\n{}",
        out.code
    );
    let trace_sets = out.code.matches(r#".headers.set("x-trace""#).count();
    assert!(
        trace_sets >= 2,
        "expected dynamic x-trace header in both 403 guard and 200 route (got {trace_sets}):\n{}",
        out.code
    );
}

#[test]
fn yusaburi_c92_outer_local_const_pre_dyn_does_not_leak_unprefixed_placeholder_in_guard() {
    // Kills mut-023 (dispatch_return.rs:827): `k.contains("__PYRIS_MW_") || v.contains("__PYRIS_MW_")`
    // When an outer middleware's dynamic header value references a local const (`__PYRIS_MW_tag`)
    // while the key `"x-tag"` is static, `emit_custom_guard_return` must skip it rather than leaking `__PYRIS_MW_`.
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  const tag = c.req.header("x-tag") ?? "d";
  c.header("X-Tag", tag);
  await next();
});
app.use("*", async (c, next) => {
  if (!c.req.header("x-ok")) {
    return c.text("denied", 403);
  }
  await next();
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "app.ts", &CompileOptions::default()).expect("compile");
    assert!(
        !out.code.contains("__PYRIS_MW_"),
        "raw __PYRIS_MW_ placeholder must never leak into emitted JS:\n{}",
        out.code
    );
}
