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
