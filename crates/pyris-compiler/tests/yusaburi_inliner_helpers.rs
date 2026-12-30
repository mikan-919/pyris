//! Cycle 64 (@yusaburi seismic audit): Targeted boundary oracle tests for
//! `codegen/inliner_cookie.rs`, `codegen/inliner_jsx.rs`, and `codegen/inliner_placeholder.rs`.

use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn cookie_max_age_exact_zero_and_400_day_upper_bound_inline_zero_ctx() {
    let src = r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.get("/zero", (c) => {
  setCookie(c, "z", "1", { maxAge: 0 });
  return c.text("ok");
});
app.get("/max", (c) => {
  setCookie(c, "m", "1", { maxAge: 34560000 });
  return c.text("ok");
});
export default app;
"#;
    let out = compile_source(src, "c64_cookie_max_age_bounds.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "maxAge: 0 and maxAge: 34560000 must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("z=1; Max-Age=0; Path=/"),
        "expected exact Max-Age=0 header:\n{}",
        out.code
    );
    assert!(
        out.code.contains("m=1; Max-Age=34560000; Path=/"),
        "expected exact Max-Age=34560000 header:\n{}",
        out.code
    );
}

#[test]
fn cookie_invalid_name_falls_back_safely() {
    let src = r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.get("/bad", (c) => {
  setCookie(c, "bad;name", "1");
  return c.text("ok");
});
export default app;
"#;
    let out = compile_source(src, "c64_cookie_invalid_name.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "cookie name with invalid separator `;` must fall back safely:\n{}",
        out.code
    );
}

#[test]
fn cookie_host_prefix_and_explicit_host_name_path_validation() {
    let valid_src = r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.get("/prefix-host", (c) => {
  setCookie(c, "sid", "1", { prefix: "host" });
  return c.text("ok");
});
app.get("/explicit-host", (c) => {
  setCookie(c, "__Host-tok", "1", { secure: true, path: "/" });
  return c.text("ok");
});
export default app;
"#;
    let valid = compile_source(valid_src, "c64_cookie_host_valid.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        valid.report.context_eliminated,
        "prefix: 'host' and __Host- with secure+path:'/' must stay Zero-Context:\n{}",
        valid.code
    );
    assert!(
        valid.code.contains("__Host-sid=1; Path=/; Secure"),
        "expected __Host-sid serialized cookie:\n{}",
        valid.code
    );
    assert!(
        valid.code.contains("__Host-tok=1; Path=/; Secure"),
        "expected __Host-tok serialized cookie:\n{}",
        valid.code
    );

    let invalid_path_src = r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.get("/bad-host", (c) => {
  setCookie(c, "__Host-tok", "1", { secure: true, path: "/admin" });
  return c.text("ok");
});
export default app;
"#;
    let invalid_path = compile_source(
        invalid_path_src,
        "c64_cookie_host_bad_path.ts",
        &CompileOptions::default(),
    )
    .expect("compile_source should succeed");
    assert!(
        !invalid_path.report.context_eliminated,
        "__Host- cookie with non-root path must fall back safely:\n{}",
        invalid_path.code
    );
}

#[test]
fn header_strict_eq_boolean_literal_simplifies_nullish_coalesce() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/flag", (c) => {
  const ok = c.req.header("x-flag") === true;
  return c.text(ok ? "y" : "n");
});
export default app;
"#;
    let out = compile_source(src, "c64_header_bool_eq.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "strict comparison with boolean literal must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("request.headers.get(\"x-flag\") === true"),
        "expected simplified header coalesce without `?? undefined`:\n{}",
        out.code
    );
}

#[test]
fn binary_expr_with_rhs_await_marks_handler_async() {
    let src = r#"
import { Hono } from "hono";
async function getVal() { return "ok"; }
const app = new Hono();
app.get("/bin-await", async (c) => c.text("prefix:" + (await getVal())));
export default app;
"#;
    let out = compile_source(src, "c64_bin_rhs_await.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "binary expression with RHS await must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("async function __pyris_fetch") || out.code.contains("async ("),
        "binary expression with await on RHS must emit an async handler:\n{}",
        out.code
    );
}

#[test]
fn nested_two_arg_except_middleware_eliminates_context() {
    let src = r#"
import { Hono } from "hono";
import { every, except } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
const app = new Hono();
app.use(
  "/api/*",
  except(
    (c) => c.req.header("x-bypass1") === "1",
    poweredBy(),
    except(
      (c) => c.req.header("x-bypass2") === "1",
      every(poweredBy(), secureHeaders()),
    ),
  ),
);
app.get("/api/ok", (c) => c.text("hi"));
export default app;
"#;
    let out = compile_source(src, "c68_nested_except.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.code.contains("hono/combine"),
        "nested 2-arg predicate except() wrapping every() must be statically flattened without hono/combine:\n{}",
        out.code
    );
    assert!(
        out.code.contains("x-bypass1") && out.code.contains("x-bypass2"),
        "both outer and inner predicate conditions must be lowered:\n{}",
        out.code
    );
}

#[test]
fn loop_ctx_set_distinct_keys_allocate_separate_vars() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { first: string; second: string } }>();
app.get("/loop-vars", (c) => {
  const items = ["a", "b"];
  for (const item of items) {
    c.set("first", item);
    c.set("second", item + "!");
  }
  return c.text(c.get("first") + ":" + c.get("second"));
});
export default app;
"#;
    let out = compile_source(src, "c68_loop_ctx_vars.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "loop setting two distinct c.set() keys must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_cv0") && out.code.contains("__pyris_cv1"),
        "distinct c.set() keys in a loop must allocate separate hoisted bindings:\n{}",
        out.code
    );
}

#[test]
fn pre_next_single_stmt_block_guard_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  if (c.req.header("x-noop") === "1") {}
  if (c.req.header("x-deny") === "1") {
    return c.text("denied", 403);
  }
  await next();
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "c72_pre_if_block_guard.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "1-stmt and empty block guards in pre-next mw must fuse Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("\"denied\""),
        "expected guard response body in fused output:\n{}",
        out.code
    );
}

#[test]
fn reserved_binding_name_request_rejects_zero_context() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/shadow", (c) => {
  const request = c.req.query("q") ?? "none";
  return c.text(request);
});
export default app;
"#;
    let out = compile_source(src, "c72_reserved_binding.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "binding reserved runtime identifier `request` must safely fall back:\n{}",
        out.code
    );
}

#[test]
fn returning_try_catch_catches_http_exception_locally() {
    let src = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
const app = new Hono();
app.get("/try-local", (c) => {
  try {
    if (c.req.query("boom")) {
      throw new HTTPException(418, { message: "teapot" });
    }
    return c.text("ok");
  } catch (e) {
    return c.text("caught:" + (e as Error).message, 418);
  }
});
export default app;
"#;
    let out = compile_source(src, "c72_try_catch_local.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "returning try/catch with local HTTPException catch must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("throw new HTTPException(") && out.code.contains("\"caught:\""),
        "throw inside local try/catch must remain a real JS throw caught by local catch:\n{}",
        out.code
    );
}

#[test]
fn if_else_404_only_in_alternate_branch_bails_out_with_trim_trailing_slash() {
    let src = r#"
import { Hono } from "hono";
import { trimTrailingSlash } from "hono/trailing-slash";
const app = new Hono();
app.use("*", trimTrailingSlash());
app.get("/alt-404", (c) => {
  let msg = "a";
  if (c.req.query("ok")) {
    msg = "b";
  } else {
    msg = "c";
    if (c.req.query("miss")) {
      return c.text("missing", 404);
    }
  }
  return c.text(msg);
});
export default app;
"#;
    let out = compile_source(src, "c72_alt_404.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "404 return only in else branch of IfBranch must bail out under trimTrailingSlash():\n{}",
        out.code
    );
}
