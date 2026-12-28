use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn cors_origin_list_exact_4_threshold_uses_prebuilt_ternary_chain() {
    // Kills mut-001 (allowHeaders present, list.len() <= 4 vs < 4)
    let src_with_ah = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";

const app = new Hono();
app.use("*", cors({
  origin: ["https://a.example", "https://b.example", "https://c.example", "https://d.example"],
  allowHeaders: ["X-Custom"],
}));
app.get("/ping", (c) => c.text("ok"));
export default app;
"#;
    let out_ah = compile_source(src_with_ah, "app.ts", &CompileOptions::default()).unwrap();
    assert!(out_ah.report.context_eliminated);
    assert!(
        out_ah.code.contains("__co === \"https://d.example\" ? __HDR_"),
        "4-origin list with allowHeaders must use pre-interned ternary chain:\n{}",
        out_ah.code
    );
    assert!(
        !out_ah.code.contains("__r.headers.set(\"access-control-allow-origin\", __co)"),
        "4-origin list with allowHeaders must not allocate mutable Headers via headers.set:\n{}",
        out_ah.code
    );

    // Kills mut-013 (allowHeaders omitted, list.len() <= 4 vs < 4)
    let src_no_ah = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";

const app = new Hono();
app.use("*", cors({
  origin: ["https://a.example", "https://b.example", "https://c.example", "https://d.example"],
}));
app.get("/ping", (c) => c.text("ok"));
export default app;
"#;
    let out_no_ah = compile_source(src_no_ah, "app.ts", &CompileOptions::default()).unwrap();
    assert!(out_no_ah.report.context_eliminated);
    assert!(
        out_no_ah.code.contains("if (!__rh) return new Response(null, __co === \"https://a.example\" ? __HDR_"),
        "4-origin list without allowHeaders must emit ternary chain in !__rh branch:\n{}",
        out_no_ah.code
    );
}

#[test]
fn cors_sync_dynamic_origin_preflight_stays_synchronous() {
    // Kills mut-005 (if *is_async && !precomputed_dyn_co vs ||)
    let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";

const app = new Hono();
app.use("*", cors({
  origin: (origin) => origin.endsWith(".example.com") ? origin : "",
}));
app.get("/ping", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "app.ts", &CompileOptions::default()).unwrap();
    assert!(out.report.context_eliminated);
    assert!(
        !out.code.contains("return (async () => {"),
        "sync dynamic CORS origin preflight must not wrap in async IIFE:\n{}",
        out.code
    );
}

#[test]
fn cors_options_fast_path_respects_dynamic_fallback_and_outer_auth_and_pre_headers() {
    // Kills mut-007 (!app.dynamic_stmts.is_empty() || app.middlewares.is_empty() vs &&)
    let src_dyn = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";

const app = new Hono();
app.use("*", cors());
for (const p of ["/a", "/b"]) {
  app.get(p, (c) => c.text(p));
}
export default app;
"#;
    let out_dyn = compile_source(src_dyn, "app.ts", &CompileOptions::default()).unwrap();
    assert!(
        !out_dyn.code.contains("if (method === \"OPTIONS\")"),
        "apps with dynamic_stmts must not emit top-level OPTIONS fast path:\n{}",
        out_dyn.code
    );

    // Kills mut-011 (is_pure_static_header_mw: && m.bearer_tokens.is_empty() vs ||)
    let src_basic_before_cors = r#"
import { Hono } from "hono";
import { basicAuth } from "hono/basic-auth";
import { cors } from "hono/cors";

const app = new Hono();
app.use("*", basicAuth({ username: "u", password: "p" }));
app.use("*", cors());
app.get("/ping", async (c) => {
  await Promise.resolve();
  return c.text("ok");
});
export default app;
"#;
    let out_basic = compile_source(src_basic_before_cors, "app.ts", &CompileOptions::default()).unwrap();
    let fetch_idx = out_basic.code.find("function __pyris_fetch(").unwrap();
    let fetch_body = &out_basic.code[fetch_idx..];
    let first_opt = fetch_body.find("if (method === \"OPTIONS\")");
    let first_basic = fetch_body.find("__BASIC_AUTH_RE");
    assert!(first_basic.is_some(), "basicAuth guard must be emitted");
    if let (Some(opt_pos), Some(basic_pos)) = (first_opt, first_basic) {
        assert!(
            basic_pos < opt_pos,
            "OPTIONS fast path must not bypass outer basicAuth:\n{}",
            fetch_body
        );
    }

    // Kills mut-009 (is_options_noop_mw: && m.post.is_empty() vs ||)
    let src_pre_csrf_before_cors = r#"
import { Hono } from "hono";
import { csrf } from "hono/csrf";
import { cors } from "hono/cors";

const app = new Hono();
app.use("*", async (c, next) => {
  c.header("x-pre-tag", "yes");
  await next();
}, csrf());
app.use("*", cors());
app.get("/ping", (c) => c.text("ok"));
export default app;
"#;
    let out_pre = compile_source(src_pre_csrf_before_cors, "app.ts", &CompileOptions::default()).unwrap();
    assert!(
        out_pre.code.contains("\"x-pre-tag\": \"yes\""),
        "outer pre header alongside csrf before cors must not be dropped by OPTIONS noop fast path:\n{}",
        out_pre.code
    );
}

#[test]
fn not_found_basic_auth_var_naming_and_jwt_payload_promotion() {
    // Kills mut-008 (bi == 0 vs bi != 0 in dispatch_not_found.rs)
    let src_ba = r#"
import { Hono } from "hono";
import { basicAuth } from "hono/basic-auth";

const app = new Hono();
app.use("*", basicAuth({ username: "admin", password: "secret" }));
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_ba = compile_source(src_ba, "app.ts", &CompileOptions::default()).unwrap();
    assert!(out_ba.report.context_eliminated);
    assert!(
        out_ba.code.contains("const __ba0 = request.headers.get(\"authorization\");"),
        "single basicAuth on 404 must name variable __ba0 (not __ba0_0):\n{}",
        out_ba.code
    );
    assert!(
        !out_ba.code.contains("__ba0_0"),
        "single basicAuth must not emit indexed __ba0_0:\n{}",
        out_ba.code
    );

    // Kills mut-012 (mw.jwt_auths.len() == 1 vs != 1 in dispatch_not_found.rs)
    let src_jwt = r#"
import { Hono } from "hono";
import { jwt } from "hono/jwt";

const app = new Hono();
app.use("*", jwt({ secret: "s3cr3t", alg: "HS256" }));
app.use("*", async (c, next) => {
  c.header("x-sub", String(c.get("jwtPayload").sub));
  await next();
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_jwt = compile_source(src_jwt, "app.ts", &CompileOptions::default()).unwrap();
    assert!(out_jwt.report.context_eliminated);
    assert!(
        out_jwt.code.contains("__pyris_jwt_0.sub") || out_jwt.code.contains("(__pyris_jwt_0).sub"),
        "404 middleware chain referencing jwtPayload with single jwt() must resolve to __pyris_jwt_0:\n{}",
        out_jwt.code
    );
    assert!(
        !out_jwt.code.contains("__pyris_jwt_0_0"),
        "single jwt() on 404 must not emit undefined __pyris_jwt_0_0:\n{}",
        out_jwt.code
    );
}
