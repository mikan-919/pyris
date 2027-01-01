use pyris_compiler::{CompileOptions, compile_source};

fn compile(src: &str) -> String {
    let opts = CompileOptions { minify: false, strict: false, ..Default::default() };
    compile_source(src, "app.ts", &opts).expect("compile_source").code
}

#[test]
fn timeout_custom_exception_arity_async_block_undefined_json_and_post_guard_boundaries() {
    // Kills mut-005 (1-arg arrow), mut-007 (2-arg timeout), mut-013 (1-stmt block arrow), mut-001 (404 status != 200)
    let ok_504 = compile(
        r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
import { HTTPException } from "hono/http-exception";
const app = new Hono();
app.use("*", timeout(50, (c) => new HTTPException(504, { res: Response.json({ err: c.req.path }, { status: 504 }) })));
app.use("/b/*", timeout(50, (c) => { return new HTTPException(504, { message: "b:" + c.req.path }); }));
app.get("/a", async (c) => c.text("ok"));
app.get("/b/x", async (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!ok_504.contains("__PyrisContext"), "expected Zero-Context:\n{ok_504}");
    assert!(
        !ok_504.contains("const __JSON_200 ="),
        "504 timeout exception must not emit __JSON_200:\n{ok_504}"
    );

    // Kills mut-001 (global/404 status == 200 emits __JSON_200)
    let global_200 = compile(
        r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
import { HTTPException } from "hono/http-exception";
const app = new Hono();
app.use("*", timeout(50, (c) => new HTTPException(200, { res: Response.json({ ok: false }) })));
app.get("/a", async (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!global_200.contains("__PyrisContext"), "expected Zero-Context:\n{global_200}");
    assert!(
        global_200.contains("__pyris_timeout("),
        "global 200 json timeout exception must emit __pyris_timeout:\n{global_200}"
    );

    // Route-level mw_idx == 0 with status == 200 fuses cleanly
    let inline_200 = compile(
        r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
import { HTTPException } from "hono/http-exception";
const app = new Hono();
app.get(
  "/a",
  timeout(50, (c) => new HTTPException(200, { res: Response.json({ ok: false }) })),
  async (c) => c.text("ok")
);
export default app;
"#,
    );
    assert!(!inline_200.contains("__PyrisContext"), "expected Zero-Context:\n{inline_200}");
    assert!(
        inline_200.contains("__pyris_timeout("),
        "route-level mw_idx==0 200 json timeout exception must emit __pyris_timeout:\n{inline_200}"
    );

    // Kills mut-020 (async 1-arg arrow without rest must fall back)
    let async_factory = compile(
        r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
import { HTTPException } from "hono/http-exception";
const app = new Hono();
app.use("*", timeout(50, async (c) => new HTTPException(504, { message: c.req.path })));
app.get("/a", async (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        async_factory.contains("__PyrisContext"),
        "async timeout exception factory must fall back:\n{async_factory}"
    );

    // Kills mut-015 (undefined fuses, unknown identifier falls back) and mut-022 (3 args falls back)
    let undef_ex = compile(
        r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
const app = new Hono();
app.use("*", timeout(50, undefined));
app.get("/a", async (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!undef_ex.contains("__PyrisContext"), "timeout(50, undefined) must fuse:\n{undef_ex}");

    let ident_ex = compile(
        r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
declare const myEx: any;
const app = new Hono();
app.use("*", timeout(50, myEx));
app.get("/a", async (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        ident_ex.contains("__PyrisContext"),
        "timeout(50, unknownIdent) must fall back:\n{ident_ex}"
    );

    let extra_arg = compile(
        r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
const app = new Hono();
app.use("*", (timeout as any)(50, undefined, "extra"));
app.get("/a", async (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        extra_arg.contains("__PyrisContext"),
        "3-arg timeout must fall back:\n{extra_arg}"
    );

    // Kills mut-009 (global 0-route timeout custom_exception calling user fn sets has_user_call -> outer fetch try/catch)
    let global_user_call = compile(
        r#"
import { Hono } from "hono";
import { timeout } from "hono/timeout";
import { HTTPException } from "hono/http-exception";
function fmtTimeout(p: string) { return "slow:" + p; }
const app = new Hono();
app.use("*", timeout(50, (c) => new HTTPException(504, { message: fmtTimeout(c.req.path) })));
export default app;
"#,
    );
    assert!(
        !global_user_call.contains("__PyrisContext"),
        "expected Zero-Context:\n{global_user_call}"
    );
    assert!(
        global_user_call.contains("return __pyris_err(err);"),
        "global timeout user call must wrap fetch in try/catch with __pyris_err:\n{global_user_call}"
    );

    // Kills mut-019 (const __pyris_ in post_guards) and mut-011 (emit_timeout_arg None -> return false)
    let post_guard_timeout = compile(
        r#"
import { Hono } from "hono";
import { timing } from "hono/timing";
import { timeout } from "hono/timeout";
import { HTTPException } from "hono/http-exception";
const app = new Hono<{ Variables: { msg: string } }>();
app.use("*", timing());
app.use("*", async (c, next) => {
  c.set("msg", c.req.header("x-m") ?? "slow");
  await next();
});
app.use("*", timeout(50, (c) => new HTTPException(504, { message: c.get("msg") })));
app.get("/slow", async (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        post_guard_timeout.contains("__PyrisContext"),
        "timeout referencing outer __pyris_ with post-guard const __pyris_ decl must fall back:\n{post_guard_timeout}"
    );
}

#[test]
fn timing_404_placeholder_param_path_and_user_call_boundaries() {
    // Kills mut-002 (single scoped timing must fuse 404 via can_fuse_404_middlewares, total_timings == 1 is allowed)
    let single_timing = compile(
        r#"
import { Hono } from "hono";
import { timing } from "hono/timing";
const app = new Hono();
app.use("/a/*", timing({ enabled: (c) => c.req.header("x-t") === "1" }));
app.get("/a/ok", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !single_timing.contains("__PyrisContext"),
        "single scoped timing must fuse 404:\n{single_timing}"
    );

    // Kills mut-018 (single param-path timing must NOT fuse 404)
    let param_timing = compile(
        r#"
import { Hono } from "hono";
import { timing } from "hono/timing";
const app = new Hono();
app.use("/users/:id/*", timing({ enabled: (c) => c.req.header("x-t") === "1" }));
app.get("/users/:id/profile", (c) => c.text(c.req.param("id")));
export default app;
"#,
    );
    assert!(
        param_timing.contains("__PyrisContext"),
        "param-path timing must fall back on 404:\n{param_timing}"
    );

    // Kills mut-008 & prevents P0 placeholder leak in global 404 fusion:
    // global c.set("orig", ...) + timing({ crossOrigin: (c) => c.get("orig") }) must resolve __PYRIS_MW_GET_ on 404
    let global_cross_origin_placeholder = compile(
        r#"
import { Hono } from "hono";
import { timing } from "hono/timing";
const app = new Hono<{ Variables: { orig: string } }>();
app.use("*", async (c, next) => {
  c.set("orig", c.req.header("x-orig") ?? "*");
  await next();
});
app.use("*", timing({ crossOrigin: (c) => c.get("orig") }));
app.get("/ok", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !global_cross_origin_placeholder.contains("__PYRIS_MW_GET_"),
        "global 404 timing crossOrigin must not leak unresolved __PYRIS_MW_GET_ placeholder:\n{global_cross_origin_placeholder}"
    );

    // Scoped timing({ crossOrigin: (c) => c.get("orig") }) resolves __pyris_var_0 on 404 without leaking placeholder
    let scoped_cross_origin_placeholder = compile(
        r#"
import { Hono } from "hono";
import { timing } from "hono/timing";
const app = new Hono<{ Variables: { orig: string } }>();
app.use("/a/*", async (c, next) => {
  c.set("orig", c.req.header("x-orig") ?? "*");
  await next();
});
app.use("/a/*", timing({ crossOrigin: (c) => c.get("orig") }));
app.get("/a/ok", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !scoped_cross_origin_placeholder.contains("__PYRIS_MW_GET_"),
        "scoped 404 timing crossOrigin must not leak unresolved __PYRIS_MW_GET_ placeholder:\n{scoped_cross_origin_placeholder}"
    );
    assert!(
        !scoped_cross_origin_placeholder.contains("__PyrisContext"),
        "scoped 404 timing crossOrigin with resolved c.set should stay Zero-Context:\n{scoped_cross_origin_placeholder}"
    );

    // Kills mut-024 (global 0-route timing calling user fn sets has_user_call -> outer fetch try/catch)
    let global_timing_call = compile(
        r#"
import { Hono } from "hono";
import { timing } from "hono/timing";
function isTimingOn(p: string) { return p.startsWith("/api"); }
const app = new Hono();
app.use("*", timing({ enabled: (c) => isTimingOn(c.req.path) }));
export default app;
"#,
    );
    assert!(
        !global_timing_call.contains("__PyrisContext"),
        "expected Zero-Context:\n{global_timing_call}"
    );
    assert!(
        global_timing_call.contains("return __pyris_err(err);"),
        "global timing user call must wrap fetch in try/catch with __pyris_err:\n{global_timing_call}"
    );
}

#[test]
fn bearer_auth_outer_headers_async_msg_and_first_async_idx_boundaries() {
    // Kills mut-012 (outer requestId + dynamic bearerAuth error must merge outer headers, not take fast path)
    let outer_hdr = compile(
        r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
import { bearerAuth } from "hono/bearer-auth";
const app = new Hono();
app.use("/p/*", requestId());
app.use("/p/*", bearerAuth({
  token: "s",
  noAuthenticationHeaderMessage: (c) => "no:" + c.req.path,
}));
app.get("/p/ok", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!outer_hdr.contains("__PyrisContext"), "expected Zero-Context:\n{outer_hdr}");
    assert!(
        outer_hdr.contains("__or.headers.forEach("),
        "bearerAuth error under requestId must merge outer headers via __or probe:\n{outer_hdr}"
    );

    // Kills mut-021 (www_async=false, msg_async=true -> is_async must be true)
    // and mut-014 (sync noAuthenticationHeader + async invalidToken -> sync guard stays before async boundary)
    let mixed_async = compile(
        r#"
import { Hono } from "hono";
import { bearerAuth } from "hono/bearer-auth";
async function fmtBad(p: string) { return "bad:" + p; }
const app = new Hono();
app.use("/m/*", bearerAuth({
  token: "s",
  noAuthenticationHeaderMessage: (c) => "no:" + c.req.path,
  invalidTokenMessage: async (c) => await fmtBad(c.req.path),
}));
app.get("/m/ok", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!mixed_async.contains("__PyrisContext"), "expected Zero-Context:\n{mixed_async}");
    assert!(
        mixed_async.contains("async () =>"),
        "async invalidTokenMessage must make guard chain async:\n{mixed_async}"
    );
    let no_auth_pos = mixed_async
        .find("\"no:\"")
        .expect("noAuthenticationHeaderMessage must be emitted");
    let async_iife_pos = mixed_async
        .find("async () =>")
        .expect("async IIFE must be emitted");
    assert!(
        no_auth_pos < async_iife_pos,
        "sync noAuthenticationHeader guard must run before async IIFE boundary:\n{mixed_async}"
    );
}
