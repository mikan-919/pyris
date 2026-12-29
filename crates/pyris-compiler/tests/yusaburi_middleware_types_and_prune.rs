use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn csrf_sec_fetch_site_only_callback_fuses_in_some_and_tracks_async_and_user_call() {
    // 1. secFetchSite-only callback inside some() fuses Zero-Context via callback path (__sfs_ok_)
    let src_some = r#"
import { Hono } from "hono";
import { some } from "hono/combine";
import { csrf } from "hono/csrf";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
app.use(
  "/s/*",
  some(
    csrf({ secFetchSite: (sfs) => sfs === "same-origin" }),
    bearerAuth({ token: "tok" })
  )
);
app.post("/s/go", (c) => c.text("ok"));
export default app;
"#;
    let out_some = compile_source(src_some, "csrf_some.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_some.report.context_eliminated,
        "expected some() with csrf secFetchSite callback to fuse Zero-Context:\n{}",
        out_some.code
    );
    assert!(
        out_some.code.contains("__sfs_ok_"),
        "expected callback CSRF codegen path (__sfs_ok_) when secFetchSite callback is present:\n{}",
        out_some.code
    );

    // 2. secFetchSite-only async callback (no origin callback) must emit async + await
    let src_async = r#"
import { Hono } from "hono";
import { csrf } from "hono/csrf";

async function checkSite(sfs: string) { return sfs === "same-origin"; }
const app = new Hono();
app.use("/a/*", csrf({ secFetchSite: async (sfs) => await checkSite(sfs) }));
app.post("/a/go", (c) => c.text("ok"));
export default app;
"#;
    let out_async = compile_source(src_async, "csrf_async.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_async.report.context_eliminated,
        "expected async secFetchSite-only csrf to fuse Zero-Context:\n{}",
        out_async.code
    );
    assert!(
        out_async.code.contains("async") && out_async.code.contains("await checkSite"),
        "expected async/await for secFetchSite-only async csrf:\n{}",
        out_async.code
    );

    // 3. secFetchSite-only sync user call (without app.onError) must still emit try/catch in fetch
    let src_err = r#"
import { Hono } from "hono";
import { csrf } from "hono/csrf";

function checkSite(sfs: string) { if (sfs === "bad") throw new Error("boom"); return true; }
const app = new Hono();
app.use("/e/*", csrf({ secFetchSite: (sfs) => checkSite(sfs) }));
app.post("/e/go", (c) => c.text("ok"));
export default app;
"#;
    let out_err = compile_source(src_err, "csrf_err.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_err.report.context_eliminated,
        "expected sync user-call secFetchSite csrf to fuse Zero-Context:\n{}",
        out_err.code
    );
    assert!(
        out_err.code.contains("try {") && out_err.code.contains("catch (err)"),
        "expected try/catch error boundary for secFetchSite user call:\n{}",
        out_err.code
    );
}

#[test]
fn ip_restriction_cidr_prefix_length_boundaries() {
    // Valid 3-digit prefix "032" (len == 3, <= 32) must fuse Zero-Context
    let src_valid = r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";

const app = new Hono();
app.use("*", ipRestriction((c) => c.req.header("x-ip") ?? "", { allowList: ["10.0.0.1/032"] }));
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_valid = compile_source(src_valid, "ip_valid_032.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_valid.report.context_eliminated,
        "expected /032 CIDR rule to fuse Zero-Context:\n{}",
        out_valid.code
    );

    // Empty prefix "10.0.0.1/" must NOT fuse (falls back safely)
    let src_empty = r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";

const app = new Hono();
app.use("*", ipRestriction((c) => c.req.header("x-ip") ?? "", { allowList: ["10.0.0.1/"] }));
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_empty = compile_source(src_empty, "ip_empty_pfx.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_empty.report.context_eliminated,
        "expected empty CIDR prefix to fall back safely:\n{}",
        out_empty.code
    );
}

#[test]
fn cors_dynamic_origin_using_route_param_resolves_placeholder() {
    let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";

const app = new Hono();
app.use("/t/:tenant/*", cors({ origin: (origin, c) => (c.req.param("tenant") === "acme" ? origin : "") }));
app.get("/t/:tenant/info", (c) => c.text(c.req.param("tenant")));
export default app;
"#;
    let out = compile_source(src, "cors_param.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.code.contains("const __pyris_co =") && out.code.contains("__s1"),
        "expected cors with c.req.param to fuse Zero-Context with resolved segment param:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("__PYRIS_MW_PARAM_"),
        "expected __PYRIS_MW_PARAM_ placeholder to be resolved:\n{}",
        out.code
    );
}

#[test]
fn custom_post_and_pre_dyn_middlewares_resolve_on_404_routes() {
    // 1. Only custom_post_steps (no pre_dyn) on global middleware must run on 404
    let src_post = r#"
import { Hono } from "hono";

const app = new Hono();
app.use("*", async (c, next) => {
  await next();
  c.header("x-post-only", "yes");
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_post = compile_source(src_post, "post_404.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_post.report.context_eliminated,
        "expected custom post-next middleware to fuse Zero-Context:\n{}",
        out_post.code
    );
    assert!(
        out_post.code.contains("404 Not Found") && out_post.code.contains("x-post-only"),
        "expected custom post-next header to be applied on 404 path:\n{}",
        out_post.code
    );

    // 2. Only pre_dyn (no custom_post_steps) with c.get() placeholder must resolve on 404
    let src_pre_dyn = r#"
import { Hono } from "hono";

const app = new Hono();
app.use("*", async (c, next) => {
  c.set("tag", c.req.header("x-tag") ?? "def");
  await next();
});
app.use("*", async (c, next) => {
  c.header("x-pre-dyn", c.get("tag"));
  await next();
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_pre = compile_source(src_pre_dyn, "pre_dyn_404.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_pre.report.context_eliminated,
        "expected pre_dyn middleware to fuse Zero-Context:\n{}",
        out_pre.code
    );
    assert!(
        !out_pre.code.contains("__PYRIS_MW_GET_"),
        "expected pre_dyn c.get() placeholder to be resolved on 404 path:\n{}",
        out_pre.code
    );
}

#[test]
fn hono_validator_cookie_obj_helper_only_emitted_when_needed() {
    // 1. Non-cookie validator (query) must NOT emit __pyris_cookies_obj
    let src_query = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const app = new Hono();
app.get(
  "/q",
  validator("query", (value, c) => ({ q: value["q"] ?? "" })),
  (c) => c.json(c.req.valid("query"))
);
export default app;
"#;
    let out_q = compile_source(src_query, "val_query.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_q.report.context_eliminated,
        "expected query validator to fuse Zero-Context:\n{}",
        out_q.code
    );
    assert!(
        !out_q.code.contains("__pyris_cookies_obj"),
        "expected query validator not to emit __pyris_cookies_obj:\n{}",
        out_q.code
    );

    // 2. Cookie validator with unused value param must NOT emit __pyris_cookies_obj
    let src_unused_cookie = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const app = new Hono();
app.get(
  "/cu",
  validator("cookie", (_value, c) => ({ ok: true })),
  (c) => c.json(c.req.valid("cookie"))
);
export default app;
"#;
    let out_cu = compile_source(src_unused_cookie, "val_cu.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_cu.report.context_eliminated,
        "expected unused-param cookie validator to fuse Zero-Context:\n{}",
        out_cu.code
    );
    assert!(
        !out_cu.code.contains("__pyris_cookies_obj"),
        "expected unused-param cookie validator not to emit __pyris_cookies_obj:\n{}",
        out_cu.code
    );

    // 3. Cookie validator passing whole `value` object MUST emit __pyris_cookies_obj
    let src_full_cookie = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const app = new Hono();
app.get(
  "/cf",
  validator("cookie", (value, c) => ({ all: value })),
  (c) => c.json(c.req.valid("cookie"))
);
export default app;
"#;
    let out_cf = compile_source(src_full_cookie, "val_cf.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_cf.report.context_eliminated,
        "expected full-object cookie validator to fuse Zero-Context:\n{}",
        out_cf.code
    );
    assert!(
        out_cf.code.contains("__pyris_cookies_obj"),
        "expected full-object cookie validator to emit __pyris_cookies_obj:\n{}",
        out_cf.code
    );
}
