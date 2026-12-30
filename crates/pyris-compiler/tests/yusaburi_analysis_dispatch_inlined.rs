use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn disjoint_404_with_unfused_scoped_mw_keeps_context_uneliminated() {
    // Kills mut-013 (analysis.rs:2279: `.filter(|mw| mw.path.raw != "*" && mw.path.raw != "/*")`):
    // When /api/* is in disjoint_404_orders and /admin/* is NOT fusable (and there is no "*"
    // middleware), all_404_fused must stay false so /admin/* stays in used_directly and
    // context_eliminated remains false.
    let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";

const app = new Hono();

app.use("/api/*", poweredBy());
app.use("/admin/*", async (c, next) => {
  await next();
  if (c.error) console.log(c.error);
});

app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "disjoint_404_unfused.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "unfused scoped /admin/* middleware must prevent context_eliminated:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__PyrisContext"),
        "expected __PyrisContext fallback for unfused /admin/* 404 path:\n{}",
        out.code
    );
}

#[test]
fn custom_post_if_without_else_c_res_replace_preserves_trailing_head_strip() {
    // Kills mut-014 (dispatch_inlined.rs:2037: `custom_post_uses_set_res(then_steps) ||
    // custom_post_uses_set_res(else_steps)`): when only the `then` branch replaces `c.res`
    // (empty `else_steps`), trailing HEAD body stripping must still be emitted after
    // `__pyris_set_res(`.
    let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.use("*", async (c, next) => {
  await next();
  if (c.req.header("x-swap")) {
    c.res = new Response("swapped");
  }
});

app.get("/hi", (c) => c.text("orig"));
export default app;
"#;
    let out = compile_source(src, "post_if_set_res_head.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion:\n{}",
        out.code
    );
    let set_res_pos = out
        .code
        .find("__pyris_set_res(")
        .expect("expected __pyris_set_res call in generated JS");
    let head_after = out.code[set_res_pos..].contains("__isHead ? new Response(null, __cpr) : __cpr");
    assert!(
        head_after,
        "expected trailing HEAD body strip after __pyris_set_res:\n{}",
        out.code
    );
}

#[test]
fn custom_post_try_finally_without_catch_preserves_try_body() {
    // Kills mut-017 (dispatch_inlined.rs:2114: `if try_steps.is_empty() && catch_clause.is_none()`):
    // A post-next `try { ... } finally { ... }` with no `catch` clause must keep `try_steps`
    // inside `try { ... } finally { ... }` instead of dropping the try block.
    let src = r#"
import { Hono } from "hono";

const app = new Hono();

app.use("*", async (c, next) => {
  await next();
  try {
    c.header("x-try-body", "kept");
  } finally {
    c.header("x-finally-body", "done");
  }
});

app.get("/tf", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "post_try_finally.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion:\n{}",
        out.code
    );
    assert!(
        out.code.contains("x-try-body"),
        "try body header was dropped:\n{}",
        out.code
    );
    assert!(
        out.code.contains("x-finally-body"),
        "finally body header missing:\n{}",
        out.code
    );
    assert!(
        out.code.contains("try {") && out.code.contains("finally {"),
        "expected try {{ ... }} finally {{ ... }} structure:\n{}",
        out.code
    );
}

#[test]
fn two_overlapping_param_scoped_powered_by_middlewares_do_not_fuse_404() {
    // Kills mut-019 (analysis.rs:266: `|| app.middlewares.len() == 1`):
    // Two overlapping param-scoped pure-static middlewares have all_pure_static=true,
    // all_renderer_only=false, len()==2, and non-global paths, so can_fuse_404_middlewares
    // must fall through and return false rather than fusing 404.
    let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";

const app = new Hono();

app.use("/a/:x/*", poweredBy({ serverName: "A" }));
app.use("/a/:y/*", poweredBy({ serverName: "B" }));

app.get("/a/1/ok", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "two_param_scoped_pb.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "two overlapping param-scoped poweredBy middlewares must not fuse 404:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__PyrisContext"),
        "expected __PyrisContext fallback for overlapping param-scoped 404 path:\n{}",
        out.code
    );
}
