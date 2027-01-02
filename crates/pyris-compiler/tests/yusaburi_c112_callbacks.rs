use pyris_compiler::{CompileOptions, compile_source};

fn compile(src: &str) -> String {
    let opts = CompileOptions {
        minify: false,
        strict: false,
        ..Default::default()
    };
    compile_source(src, "app.ts", &opts)
        .expect("compile_source")
        .code
}

#[test]
fn ip_restriction_on_error_arity_json200_user_call_and_placeholder_boundaries() {
    // Kills mut-009 (2-arg onError `(remote, c) => ...` must fuse Zero-Context),
    // mut-001 (global/404 status == 200 emits __JSON_200, status != 200 does not),
    // mut-022 (mw_idx == 0 vs mw_idx == 1 with status == 200),
    // mut-013 (sync onError with user helper call triggers try/catch).
    let status_403 = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
function fmtDeny(addr: string) { return "deny:" + addr; }
const app = new Hono();
app.use("*", ipRestriction((c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }), { denyList: ["1.2.3.4"] }, (remote, c) => c.json({ err: fmtDeny(remote.addr) }, 403)));
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !status_403.contains("__PyrisContext"),
        "2-arg ipRestriction onError must fuse Zero-Context:\n{status_403}"
    );
    assert!(
        !status_403.contains("const __JSON_200 ="),
        "403 ipRestriction onError must not emit __JSON_200:\n{status_403}"
    );
    assert!(
        status_403.contains("try {"),
        "sync ipRestriction onError with user helper must wrap try/catch:\n{status_403}"
    );

    let status_200 = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
const app = new Hono();
app.use("*", ipRestriction((c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }), { denyList: ["1.2.3.4"] }, (remote, c) => c.json({ blocked: remote.addr })));
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !status_200.contains("__PyrisContext"),
        "200 json ipRestriction onError must fuse Zero-Context:\n{status_200}"
    );
    assert!(
        status_200.contains("const __JSON_200 ="),
        "mw_idx == 0 status 200 json ipRestriction onError must emit __JSON_200:\n{status_200}"
    );

    let mw_idx_1_200 = compile(
        r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { ipRestriction } from "hono/ip-restriction";
const app = new Hono();
app.get(
  "/a",
  poweredBy(),
  ipRestriction((c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }), { denyList: ["1.2.3.4"] }, (remote, c) => c.json({ blocked: remote.addr })),
  (c) => c.text("ok")
);
export default app;
"#,
    );
    assert!(
        !mw_idx_1_200.contains("__PyrisContext"),
        "mw_idx == 1 ipRestriction onError must fuse Zero-Context:\n{mw_idx_1_200}"
    );
    assert!(
        !mw_idx_1_200.contains("const __JSON_200 ="),
        "mw_idx == 1 under poweredBy() must not emit __JSON_200:\n{mw_idx_1_200}"
    );

    // Kills mut-012 (on_error_uses_placeholders resolves outer c.get("tenant"))
    // and mut-021 (has_unresolved_route_placeholders guards 404 fusion when c.req.param("id") is used).
    let with_placeholders = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
const app = new Hono();
app.use("*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "pub");
  await next();
});
app.use("*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  (remote, c) => c.text(c.get("tenant") + ":" + (c.req.param("id") ?? "nf") + ":" + remote.addr, 403)
));
app.get("/items/:id", (c) => c.text(c.req.param("id")));
export default app;
"#,
    );
    assert!(
        !with_placeholders.contains("__PyrisContext"),
        "ipRestriction onError with c.get() + c.req.param() must fuse Zero-Context:\n{with_placeholders}"
    );
    assert!(
        !with_placeholders.contains("__PYRIS_MW_GET_"),
        "outer c.get() placeholder must be resolved:\n{with_placeholders}"
    );
    assert!(
        !with_placeholders.contains("__PYRIS_MW_PARAM_"),
        "route c.req.param() placeholder must be resolved:\n{with_placeholders}"
    );
}

#[test]
fn ip_restriction_async_on_error_route_global_scoped_and_custom_not_found_boundaries() {
    // Kills mut-013 (zero-route global 404 sync ipRestriction onError with user helper wraps try/catch)
    let zero_route_sync_user_call = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
function fmtDeny(addr: string) { return "deny:" + addr; }
const app = new Hono();
app.use("*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  (remote, c) => c.text(fmtDeny(remote.addr), 403)
));
export default app;
"#,
    );
    assert!(
        !zero_route_sync_user_call.contains("__PyrisContext"),
        "zero-route global 404 sync ipRestriction must fuse:\n{zero_route_sync_user_call}"
    );
    assert!(
        zero_route_sync_user_call.contains("try {"),
        "zero-route global 404 sync ipRestriction with user call must emit try/catch:\n{zero_route_sync_user_call}"
    );

    // Kills mut-003 (zero-route global 404 async ipRestriction emits async IIFE)
    let zero_route_global_async = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.use("*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  async (remote, c) => c.text(await lookupReason(remote.addr), 403)
));
export default app;
"#,
    );
    assert!(
        !zero_route_global_async.contains("__PyrisContext"),
        "zero-route global async ipRestriction onError must fuse Zero-Context:\n{zero_route_global_async}"
    );
    assert!(
        zero_route_global_async.contains("async () =>"),
        "zero-route global async ipRestriction onError must emit async IIFE:\n{zero_route_global_async}"
    );

    // Kills mut-015 (route-level async ipRestriction on sync handler emits async IIFE)
    let route_level_async = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.get(
  "/a",
  ipRestriction(
    (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
    { denyList: ["1.2.3.4"] },
    async (remote, c) => c.text(await lookupReason(remote.addr), 403)
  ),
  (c) => c.text("ok")
);
export default app;
"#,
    );
    assert!(
        !route_level_async.contains("__PyrisContext"),
        "route-level async ipRestriction must fuse Zero-Context:\n{route_level_async}"
    );
    assert!(
        route_level_async.contains("async () =>"),
        "route-level async ipRestriction on sync handler must emit async IIFE:\n{route_level_async}"
    );
    assert!(
        !route_level_async.contains("\n  try {\n"),
        "route-level async ipRestriction sets inlined.is_async so __pyris_fetch needs no outer try/catch:\n{route_level_async}"
    );

    // Kills mut-004 (async ipRestriction before logger() on route must fall back)
    let async_before_logger_route = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
import { logger } from "hono/logger";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.get(
  "/a",
  ipRestriction(
    (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
    { denyList: ["1.2.3.4"] },
    async (remote, c) => c.text(await lookupReason(remote.addr), 403)
  ),
  logger(),
  (c) => c.text("ok")
);
export default app;
"#,
    );
    assert!(
        async_before_logger_route.contains("__PyrisContext"),
        "async ipRestriction before logger() on route must fall back:\n{async_before_logger_route}"
    );

    // Kills mut-002 & mut-014 (param-path scoped async ipRestriction 404 must fall back)
    let scoped_param_async = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.use("/api/:tenant/*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  async (remote, c) => c.text(await lookupReason(remote.addr), 403)
));
app.get("/api/:tenant/ok", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        scoped_param_async.contains("__PyrisContext"),
        "param-path scoped async ipRestriction 404 must fall back:\n{scoped_param_async}"
    );

    // Kills mut-023 (async ipRestriction 404 middleware overlapping a later logger() middleware must fall back)
    let dual_async_404 = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
import { logger } from "hono/logger";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.use("*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  async (remote, c) => c.text(await lookupReason(remote.addr), 403)
));
app.use("/api/*", logger());
export default app;
"#,
    );
    assert!(
        dual_async_404.contains("__PyrisContext"),
        "async ipRestriction 404 overlapping later logger() must fall back:\n{dual_async_404}"
    );

    // Kills mut-017 (zero-route custom app.notFound with global async ipRestriction emits async IIFE)
    let custom_nf_async = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.use("*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  async (remote, c) => c.text(await lookupReason(remote.addr), 403)
));
app.notFound((c) => c.text("custom-404", 404));
export default app;
"#,
    );
    assert!(
        !custom_nf_async.contains("__PyrisContext"),
        "custom notFound + async ipRestriction onError must fuse Zero-Context:\n{custom_nf_async}"
    );
    assert!(
        custom_nf_async.contains("async () =>"),
        "custom notFound + async ipRestriction onError must emit async IIFE:\n{custom_nf_async}"
    );

    // Kills mut-007 (custom app.notFound with async ipRestriction before logger() must fall back)
    let custom_nf_async_before_logger = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
import { logger } from "hono/logger";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.use("*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  async (remote, c) => c.text(await lookupReason(remote.addr), 403)
));
app.use("*", logger());
app.notFound((c) => c.text("custom-404", 404));
export default app;
"#,
    );
    assert!(
        custom_nf_async_before_logger.contains("__PyrisContext"),
        "custom notFound + async ipRestriction before logger() must fall back:\n{custom_nf_async_before_logger}"
    );
}

#[test]
fn secure_headers_csp_first_directive_has_no_leading_semicolon() {
    // Kills mut-010 (middleware_bindings.rs:439 `if idx > 0` -> `if idx >= 0`)
    let code = compile(
        r#"
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
const app = new Hono();
app.use("*", secureHeaders({
  contentSecurityPolicy: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'", (c) => "https://" + (c.req.header("x-h") ?? "a") + ".example.com"],
  },
}));
app.get("/", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !code.contains("__PyrisContext"),
        "dynamic CSP callback must fuse Zero-Context:\n{code}"
    );
    assert!(
        code.contains("\"default-src 'self'; script-src 'self' \""),
        "first CSP directive must not have leading semicolon:\n{code}"
    );
    assert!(
        !code.contains("\"; default-src"),
        "first CSP directive must never start with '; ':\n{code}"
    );
}

#[test]
fn ip_restriction_two_arg_allow_list_except_zero_route_sync_and_on_error_boundaries() {
    // Kills mut-011 (2-arg ipRestriction without onError must fuse Zero-Context),
    // mut-005 (some(ipRestriction denyList-only) must not emit allow-list rejection),
    // mut-016 (some(ipRestriction allowList: ["*"]) must not emit allow-list rejection).
    let two_arg_deny = compile(
        r#"
import { Hono } from "hono";
import { some } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { ipRestriction } from "hono/ip-restriction";
const app = new Hono();
app.use("*", some(
  ipRestriction(
    (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
    { denyList: ["1.2.3.4"] }
  ),
  bearerAuth({ token: "secret" })
));
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !two_arg_deny.contains("__PyrisContext"),
        "2-arg ipRestriction inside some() must fuse Zero-Context:\n{two_arg_deny}"
    );
    assert!(
        !two_arg_deny.contains("!(false)"),
        "denyList-only ipRestriction inside some() must not emit allow-list check:\n{two_arg_deny}"
    );

    let wildcard_allow = compile(
        r#"
import { Hono } from "hono";
import { some } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { ipRestriction } from "hono/ip-restriction";
const app = new Hono();
app.use("*", some(
  ipRestriction(
    (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
    { allowList: ["*"], denyList: ["1.2.3.4"] }
  ),
  bearerAuth({ token: "secret" })
));
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !wildcard_allow.contains("__PyrisContext"),
        "wildcard allowList ipRestriction inside some() must fuse Zero-Context:\n{wildcard_allow}"
    );
    assert!(
        !wildcard_allow.contains("!(true)"),
        "allowList: ['*'] inside some() must not emit allow-list check:\n{wildcard_allow}"
    );

    // Kills mut-002 (analysis_404.rs:174 `except(..., async ipRestriction)` on 404 must fall back)
    let except_async = compile(
        r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { ipRestriction } from "hono/ip-restriction";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.use("*", except(
  "/health",
  ipRestriction(
    (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
    { denyList: ["1.2.3.4"] },
    async (remote, c) => c.text(await lookupReason(remote.addr), 403)
  )
));
app.get("/health", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !except_async.contains("__PyrisContext"),
        "except() wrapping async ipRestriction fuses via unified 404:\n{except_async}"
    );
    assert!(
        except_async.contains("if (pathname === \"/health\") return ")
            && except_async.contains("return (async () =>"),
        "except() wrapping async ipRestriction must route through unified 404 (not legacy fuse_404_mw):\n{except_async}"
    );

    // Kills mut-013 (analysis.rs:328 zero-route global 404 sync ipRestriction with user call wraps try/catch)
    let zero_route_sync_user_call = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
function fmtDeny(addr: string) { return "deny:" + addr; }
const app = new Hono();
app.use("*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  (remote, c) => c.text(fmtDeny(remote.addr), 403)
));
export default app;
"#,
    );
    assert!(
        !zero_route_sync_user_call.contains("__PyrisContext"),
        "zero-route sync ipRestriction with user call must fuse Zero-Context:\n{zero_route_sync_user_call}"
    );
    assert!(
        zero_route_sync_user_call.contains("\n  try {\n"),
        "zero-route sync ipRestriction with user call must emit outer try/catch in __pyris_fetch:\n{zero_route_sync_user_call}"
    );

    // Kills mut-015 (dispatch_chain.rs:759 route-level async ipRestriction marks inlined.is_async = true for onError .catch)
    let route_async_on_error = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.onError((err, c) => c.text("err:" + err.message, 500));
app.get(
  "/a",
  ipRestriction(
    (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
    { denyList: ["1.2.3.4"] },
    async (remote, c) => c.text(await lookupReason(remote.addr), 403)
  ),
  (c) => c.text("ok")
);
export default app;
"#,
    );
    assert!(
        route_async_on_error.contains("__PyrisContext"),
        "route async ipRestriction + app.onError must fall back when inlined.is_async is set:\n{route_async_on_error}"
    );

    // Kills mut-017 (dispatch_not_found.rs:574 custom notFound + async ipRestriction marks nf_res.is_async = true)
    let nf_async_on_error = compile(
        r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
async function lookupReason(addr: string) { return "blocked:" + addr; }
const app = new Hono();
app.onError((err, c) => c.text("err:" + err.message, 500));
app.use("*", ipRestriction(
  (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
  { denyList: ["1.2.3.4"] },
  async (remote, c) => c.text(await lookupReason(remote.addr), 403)
));
app.notFound((c) => c.text("custom-404", 404));
export default app;
"#,
    );
    assert!(
        nf_async_on_error.contains("__PyrisContext"),
        "custom notFound + async ipRestriction + app.onError must fall back when nf_res.is_async is set:\n{nf_async_on_error}"
    );

    // Kills mut-024 (inliner_types.rs:170 block-body sync callback with allow_await=false must fuse Zero-Context)
    let sync_body_limit_on_error = compile(
        r#"
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
const app = new Hono();
app.post(
  "/up",
  bodyLimit({ maxSize: 16, onError: (c) => { return c.text("too big", 413); } }),
  (c) => c.text("ok")
);
export default app;
"#,
    );
    assert!(
        !sync_body_limit_on_error.contains("__PyrisContext"),
        "sync bodyLimit onError must fuse Zero-Context:\n{sync_body_limit_on_error}"
    );
}
