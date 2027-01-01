use pyris_compiler::{compile_source, CompileOptions};

#[test]
fn jwt_guard_uses_headers_set_for_outer_non_append_pre_dyn_and_append_for_set_cookie() {
    let src = r#"
import { Hono } from "hono";
import { jwt } from "hono/jwt";

const app = new Hono();
app.use("*", async (c, next) => {
  c.header("X-Trace", c.req.header("x-in") ?? "none");
  c.header("Set-Cookie", "sid=" + (c.req.header("x-sid") ?? "0"), { append: true });
  await next();
});
app.use("/secure/*", jwt({ secret: "topsecret", alg: "HS256" }));
app.get("/secure/data", (c) => c.text("ok"));
export default app;
"#;
    let res = compile_source(
        src,
        "app.ts",
        &CompileOptions {
            minify: false,
            strict: true,
            ..Default::default()
        },
    )
    .expect("compile_source should succeed in Zero-Context mode");
    assert!(
        !res.code.contains("__PyrisContext"),
        "expected Zero-Context compilation"
    );
    assert!(
        res.code.contains(r#"__r.headers.set("x-trace","#),
        "expected non-append outer pre_dyn on JWT 401 to use .headers.set, got:\n{}",
        res.code
    );
    assert!(
        !res.code.contains(r#"__r.headers.append("x-trace","#),
        "non-append outer pre_dyn must not use .headers.append on JWT 401"
    );
    assert!(
        res.code.contains(r#"__r.headers.append("set-cookie","#),
        "expected set-cookie outer pre_dyn on JWT 401 to use .headers.append"
    );
}
