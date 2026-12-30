use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn two_static_get_and_all_routes_use_direct_if_instead_of_switch() {
    let get_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => c.text("a"));
app.get("/b", (c) => c.text("b"));
export default app;
"#;
    let out_get = compile_source(get_src, "two_get.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_get.code.contains("switch (pathname)"),
        "2 static GET routes should use direct if dispatch:\n{}",
        out_get.code
    );
    assert!(
        out_get.code.contains("if (pathname === \"/a\")")
            && out_get.code.contains("if (pathname === \"/b\")"),
        "expected direct if checks for /a and /b:\n{}",
        out_get.code
    );

    let all_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.all("/x", (c) => c.text("x"));
app.all("/y", (c) => c.text("y"));
export default app;
"#;
    let out_all = compile_source(all_src, "two_all.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_all.code.contains("switch (pathname)"),
        "2 static ALL routes should use direct if dispatch:\n{}",
        out_all.code
    );
    assert!(
        out_all.code.contains("if (pathname === \"/x\")")
            && out_all.code.contains("if (pathname === \"/y\")"),
        "expected direct if checks for ALL /x and /y:\n{}",
        out_all.code
    );
}

#[test]
fn three_static_routes_emit_unique_switch_cases_without_duplicating_last_path() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => c.text("same"));
app.get("/b", (c) => c.text("same"));
app.get("/c", (c) => c.text("other"));
export default app;
"#;
    let out = compile_source(src, "three_static.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.code.contains("switch (pathname)"),
        "3 static routes should emit switch (pathname):\n{}",
        out.code
    );
    assert_eq!(
        out.code.matches("case \"/a\":").count(),
        1,
        "case \"/a\": must appear once:\n{}",
        out.code
    );
    assert_eq!(
        out.code.matches("case \"/b\":").count(),
        1,
        "case \"/b\": must appear once:\n{}",
        out.code
    );
    assert_eq!(
        out.code.matches("case \"/c\":").count(),
        1,
        "case \"/c\": must appear once:\n{}",
        out.code
    );
}

#[test]
fn get_method_branch_is_ordered_before_alphabetically_earlier_methods() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.delete("/item", (c) => c.text("deleted"));
app.get("/item", (c) => c.text("got"));
export default app;
"#;
    let out = compile_source(src, "method_order.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    let fetch_idx = out
        .code
        .find("function __pyris_fetch")
        .expect("missing __pyris_fetch");
    let fetch_body = &out.code[fetch_idx..];
    let after_m = fetch_body
        .find("const __m =")
        .map(|i| &fetch_body[i + 25..])
        .unwrap_or(fetch_body);
    let get_pos = after_m
        .find("\"GET\"")
        .expect("expected GET branch in dispatch");
    let del_pos = after_m
        .find("\"DELETE\"")
        .expect("expected DELETE branch in dispatch");
    assert!(
        get_pos < del_pos,
        "GET must be checked before DELETE for hot-path ordering:\n{after_m}"
    );
}

#[test]
fn async_fallback_without_on_error_uses_pyris_err_not_on_error() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/inlined-async", async (c) => {
  await Promise.resolve();
  return c.text("ok");
});
app.get("/fb", (c) => {
  const ctx = c;
  return ctx.text("fb");
});
export default app;
"#;
    let out = compile_source(src, "async_fb_no_oe.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "expected fallback context for escaped c:\n{}",
        out.code
    );
    let fetch_idx = out
        .code
        .find("function __pyris_fetch")
        .expect("missing __pyris_fetch");
    let fetch_body = &out.code[fetch_idx..];
    assert!(
        !fetch_body.contains("__pyris_on_error("),
        "must not emit __pyris_on_error in __pyris_fetch async_catch when app.onError is absent:\n{fetch_body}"
    );
    assert!(
        fetch_body.contains("return __pyris_err(err);"),
        "expected __pyris_err(err) catch fallback in __pyris_fetch:\n{fetch_body}"
    );
}

#[test]
fn static_route_with_fused_middleware_keeps_mutable_let_pathname_for_decoding() {
    let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", poweredBy());
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "static_mw_let_path.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion:\n{}",
        out.code
    );
    assert!(
        out.code.contains("let pathname ="),
        "middleware presence requires mutable `let pathname` for percent-decoding:\n{}",
        out.code
    );
}

#[test]
fn non_returning_for_of_identifier_target_allows_local_var_and_rejects_c_reassignment() {
    let ok_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/ok", (c) => {
  let last = "";
  if (c.req.query("run")) {
    for (last of ["a", "b"]) {
      last = last.toUpperCase();
    }
  }
  return c.text(last);
});
export default app;
"#;
    let out_ok = compile_source(ok_src, "for_of_ident_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "nested non-returning for (last of ...) with non-c identifier should fuse Zero-Context:\n{}",
        out_ok.code
    );

    let bad_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/bad", (c) => {
  if (c.req.query("run")) {
    for (c of [c]) {
      void c;
    }
  }
  return c.text("bad");
});
export default app;
"#;
    let out_bad = compile_source(bad_src, "for_of_ident_bad.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_bad.report.context_eliminated,
        "nested for (c of ...) reassigning c must fall back safely:\n{}",
        out_bad.code
    );
}

#[test]
fn returning_for_loop_with_uninitialized_let_header_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/u", (c) => {
  for (let i; i !== 2; i = (i ?? 0) + 1) {
    if (i === 1) return c.text("one");
  }
  return c.text("done");
});
export default app;
"#;
    let out = compile_source(src, "for_uninit_let.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "returning for-loop with uninitialized `let i` header should fuse Zero-Context:\n{}",
        out.code
    );
}

#[test]
fn proxy_init_does_not_rewrite_non_context_req_property_to_request() {
    let src = r#"
import { Hono } from "hono";
import { proxy } from "hono/proxy";
const app = new Hono();
const holder = { req: { method: "GET" } };
app.get("/p", (c) => proxy("https://example.com/api", holder.req));
export default app;
"#;
    let out = compile_source(src, "proxy_non_c_req.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "proxy with non-context holder.req should stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("holder.req"),
        "holder.req must be preserved verbatim, not rewritten to `request`:\n{}",
        out.code
    );
}

#[test]
fn throw_route_under_request_id_middleware_falls_back_safely() {
    let src = r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
const app = new Hono();
app.use("*", requestId());
app.get("/boom", (c) => {
  throw new Error("boom");
});
export default app;
"#;
    let out = compile_source(src, "throw_under_reqid.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "direct throw under dynamic-header middleware (requestId) must fall back safely:\n{}",
        out.code
    );
}
