use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn dispatch_inlined_equal_timeout_keeps_outer_mw_idx_and_shorter_inner_wins() {
    // Two equal timeout(500) middlewares separated by poweredBy({ serverName: "Inner" }):
    // strict `<` keeps the earlier mw_idx (0), so the 504 timeout header must NOT include "Inner".
    let equal_src = r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", timeout(500));
app.use("*", poweredBy({ serverName: "Inner" }));
app.use("*", timeout(500));
app.get("/slow", async (c) => {
  const v = await Promise.resolve("ok");
  return c.text(v);
});
export default app;
"#;
    let eq_res = compile_source(equal_src, "app.ts", &CompileOptions::default()).expect("compile equal timeout");
    assert!(
        !eq_res.code.contains("__PyrisContext"),
        "expected zero-context equal timeout:\n{}",
        eq_res.code
    );
    // The 504 status header pool entry must NOT contain "Inner" or reuse __HDR_0.headers when outer timeout(500) wins.
    let status_504_line = eq_res
        .code
        .lines()
        .find(|l| l.contains("status: 504"))
        .expect("expected 504 timeout header init");
    assert!(
        !status_504_line.contains("Inner") && !status_504_line.contains("__HDR_0.headers"),
        "equal outer timeout(500) must not include inner poweredBy header in 504 init: {status_504_line}"
    );

    // Strictly shorter inner timeout(100) wins over outer timeout(500) and DOES include "Inner" (directly or via __HDR_0.headers).
    let shorter_src = equal_src.replace(
        "app.use(\"*\", poweredBy({ serverName: \"Inner\" }));\napp.use(\"*\", timeout(500));",
        "app.use(\"*\", poweredBy({ serverName: \"Inner\" }));\napp.use(\"*\", timeout(100));",
    );
    let sh_res = compile_source(&shorter_src, "app.ts", &CompileOptions::default()).expect("compile shorter timeout");
    let sh_504_line = sh_res
        .code
        .lines()
        .find(|l| l.contains("status: 504"))
        .expect("expected 504 timeout header init for shorter inner timeout");
    assert!(
        sh_504_line.contains("Inner") || sh_504_line.contains("__HDR_0.headers"),
        "shorter inner timeout(100) must include outer poweredBy header in 504 init: {sh_504_line}"
    );
}

#[test]
fn dispatch_inlined_cors_on_get_only_route_omits_dead_options_preflight() {
    let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";

const app = new Hono();
app.use("/api/*", cors());
app.get("/api/ping", (c) => c.text("pong"));
export default app;
"#;
    let res = compile_source(src, "app.ts", &CompileOptions::default()).expect("compile");
    assert!(!res.code.contains("__PyrisContext"), "expected zero-context:\n{}", res.code);
    // Inside the GET /api/ping handler block, no dead OPTIONS preflight check may be emitted.
    let get_block = res
        .code
        .split("if (__m === \"GET\") {")
        .nth(1)
        .expect("expected GET method dispatch block")
        .split("\n    }\n")
        .next()
        .unwrap_or("");
    assert!(
        !get_block.contains("OPTIONS") && !get_block.contains("access-control-request-headers"),
        "GET-only route must not emit dead OPTIONS preflight inside GET handler:\n{get_block}"
    );
}

#[test]
fn dispatch_inlined_unfusible_guard_and_if_step_return_false_and_fallback_safely() {
    // Raw `new Response(...)` inside a custom guard preceded by poweredBy() cannot be emitted
    // by emit_custom_guard_return(), so emit_inlined_response_with_mws() must return false and
    // fall back to __PyrisContext rather than emitting an empty/dropped route handler.
    let guard_src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.use("*", async (c, next) => {
  if (!c.req.header("x-auth")) {
    return Response.redirect(c.req.query("next") || "https://example.com/login");
  }
  await next();
});
app.get("/secret", (c) => c.text("secret-ok"));
export default app;
"#;
    let g_res = compile_source(guard_src, "app.ts", &CompileOptions::default()).expect("compile guard fallback");
    assert!(
        g_res.code.contains("__PyrisContext"),
        "unfusible raw Response guard with outer poweredBy must fall back to __PyrisContext:\n{}",
        g_res.code
    );
    assert!(
        g_res.code.contains("secret-ok"),
        "fallback must preserve the route handler body:\n{}",
        g_res.code
    );

    // Same unfusible raw Response nested inside CustomMwStep::If must also return false and fall back.
    let if_src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.use("*", async (c, next) => {
  if (c.req.header("x-check") === "1") {
    if (!c.req.header("x-auth")) {
      return Response.redirect(c.req.query("next") || "https://example.com/login");
    }
    c.set("checked", "yes");
  }
  await next();
});
app.get("/secret", (c) => c.text(c.get("checked") || "no"));
export default app;
"#;
    let i_res = compile_source(if_src, "app.ts", &CompileOptions::default()).expect("compile if-step fallback");
    assert!(
        i_res.code.contains("__PyrisContext"),
        "unfusible dynamic redirect inside CustomMwStep::If must fall back to __PyrisContext:\n{}",
        i_res.code
    );
    assert!(
        i_res.code.contains("checked"),
        "fallback must preserve the route handler:\n{}",
        i_res.code
    );
}

#[test]
fn inliner_resp_new_response_two_args_integer_status_and_non_response_ctor_boundaries() {
    // 2-argument `new Response(body, { status: 201, headers: { "x-k": "v" } })` fuses Zero-Context.
    let ok_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/created", () => new Response("ok", { status: 201, headers: { "x-k": "v" } }));
export default app;
"#;
    let ok_res = compile_source(ok_src, "app.ts", &CompileOptions::default()).expect("compile 2-arg Response");
    assert!(
        !ok_res.code.contains("__PyrisContext"),
        "2-arg new Response with integer status must fuse Zero-Context:\n{}",
        ok_res.code
    );
    assert!(ok_res.code.contains("201"), "expected status 201:\n{}", ok_res.code);
    assert!(ok_res.code.contains("x-k"), "expected header x-k:\n{}", ok_res.code);

    // Fractional status (201.5) must NOT fuse as a static status.
    let frac_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/frac", () => new Response("ok", { status: 201.5 }));
export default app;
"#;
    let frac_res = compile_source(frac_src, "app.ts", &CompileOptions::default()).expect("compile fractional status");
    assert!(
        frac_res.code.contains("__PyrisContext"),
        "fractional status 201.5 must fall back:\n{}",
        frac_res.code
    );

    // Non-Response constructor (`new CustomResp("ok")`) must NOT be mis-inlined as `new Response("ok")`.
    let custom_src = r#"
import { Hono } from "hono";
class CustomResp extends Response {
  constructor(body: string) { super(body, { status: 202 }); }
}
const app = new Hono();
app.get("/custom", () => new CustomResp("ok"));
export default app;
"#;
    let custom_res = compile_source(custom_src, "app.ts", &CompileOptions::default()).expect("compile CustomResp");
    assert!(
        custom_res.code.contains("new CustomResp"),
        "non-Response constructor must not be rewritten to new Response:\n{}",
        custom_res.code
    );
}

#[test]
fn middleware_combine_nested_two_arg_except_multi_guard_and_array_conditions_preserve_all_parts() {
    // 1. Multi-mw except containing a 2-argument inner `except(cond2, secureHeaders())` hits
    //    `collect_except_leaves` `call.arguments.len() >= 2` boundary and fuses Zero-Context.
    let nested_src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";

const app = new Hono();
app.use("*", except(
  (c) => c.req.header("x-skip-a") === "1",
  poweredBy(),
  except((c) => c.req.header("x-skip-b") === "1", secureHeaders()),
));
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let n_res = compile_source(nested_src, "app.ts", &CompileOptions::default()).expect("compile nested 2-arg except");
    assert!(
        !n_res.code.contains("__PyrisContext") && !n_res.code.contains("hono/combine"),
        "nested 2-arg except inside multi-mw except must fuse Zero-Context:\n{}",
        n_res.code
    );
    assert!(
        n_res.code.contains("x-skip-a") && n_res.code.contains("x-skip-b"),
        "both outer and inner except predicates must be emitted:\n{}",
        n_res.code
    );

    // 2. `except(cond, bearerAuth, basicAuth)` has guards.len() == 2 in `build_except_some_branches`
    //    and must preserve BOTH guards (not drop the second guard via `guards.len() != 1`).
    let multi_guard_src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";

const app = new Hono();
app.use("*", except(
  (c) => c.req.header("x-bypass") === "1",
  bearerAuth({ token: "secret-tok" }),
  basicAuth({ username: "u1", password: "p1" }),
));
app.get("/priv", (c) => c.text("priv"));
export default app;
"#;
    let mg_res = compile_source(multi_guard_src, "app.ts", &CompileOptions::default()).expect("compile multi-guard except");
    assert!(
        !mg_res.code.contains("__PyrisContext") && !mg_res.code.contains("hono/combine"),
        "multi-guard except must fuse Zero-Context:\n{}",
        mg_res.code
    );
    assert!(
        mg_res.code.contains("Bearer secret-tok") && mg_res.code.contains("Basic "),
        "both bearerAuth and basicAuth guards must be preserved in generated code:\n{}",
        mg_res.code
    );

    // 3. `except(["/health", pred], bearerAuth)` has parts.len() == 2 in `extract_except_condition_pred`
    //    and must join BOTH conditions with `||` (not drop the second condition via `parts.len() != 1`).
    let arr_cond_src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
app.use("*", except(
  ["/health", (c) => c.req.header("x-arr-skip") === "1"],
  bearerAuth({ token: "tok2" }),
));
app.get("/health", (c) => c.text("up"));
app.get("/data", (c) => c.text("data"));
export default app;
"#;
    let ac_res = compile_source(arr_cond_src, "app.ts", &CompileOptions::default()).expect("compile array cond except");
    assert!(
        !ac_res.code.contains("__PyrisContext") && !ac_res.code.contains("hono/combine"),
        "mixed array except must fuse Zero-Context:\n{}",
        ac_res.code
    );
    assert!(
        ac_res.code.contains("/health") && ac_res.code.contains("x-arr-skip") && ac_res.code.contains("||"),
        "mixed array except must emit both /health and x-arr-skip joined with ||:\n{}",
        ac_res.code
    );
}
