use pyris_compiler::{CompileOptions, compile_source};

fn compile(src: &str) -> String {
    compile_source(
        src,
        "app.ts",
        &CompileOptions {
            minify: false,
            strict: false,
            ..Default::default()
        },
    )
    .expect("compile_source should succeed")
    .code
}

#[test]
fn body_limit_on_error_arity_async_block_undefined_and_json_const_boundaries() {
    // Kills mut-007 (1-arg arrow), mut-014 (1-stmt block), mut-001 & mut-017 (status == 200 & mw_idx == 0)
    let ok_413 = compile(
        r#"
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
const app = new Hono();
app.use("/a/*", bodyLimit({ maxSize: 16, onError: (c) => c.json({ err: c.req.path }, 413) }));
app.use("/b/*", bodyLimit({ maxSize: 16, onError: (c) => { return c.text("big:" + c.req.path, 413); } }));
app.post("/a/up", (c) => c.text("ok"));
app.post("/b/up", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!ok_413.contains("__PyrisContext"), "expected Zero-Context:\n{ok_413}");
    assert!(!ok_413.contains("const __JSON_200 ="), "413 onError must not emit __JSON_200 const:\n{ok_413}");

    // status == 200 at mw_idx == 0 must emit __JSON const (kills mut-017 and mut-001)
    let ok_200 = compile(
        r#"
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
const app = new Hono();
app.use("/a/*", bodyLimit({ maxSize: 16, onError: (c) => c.json({ ok: false }) }));
app.post("/a/up", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!ok_200.contains("__PyrisContext"), "expected Zero-Context:\n{ok_200}");
    assert!(ok_200.contains("const __JSON_200 ="), "200 json onError at mw_idx==0 must emit __JSON_200:\n{ok_200}");

    // async arrow onError must fall back safely (kills mut-020)
    let async_cb = compile(
        r#"
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
const app = new Hono();
app.use("/a/*", bodyLimit({ maxSize: 16, onError: async (c) => c.text("async", 413) }));
app.post("/a/up", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(async_cb.contains("__PyrisContext"), "async onError must fall back:\n{async_cb}");

    // onError: undefined fuses with default 413; onError: unknownIdent falls back (kills mut-021)
    let undef_cb = compile(
        r#"
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
const app = new Hono();
app.use("/a/*", bodyLimit({ maxSize: 16, onError: undefined }));
app.post("/a/up", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!undef_cb.contains("__PyrisContext"), "onError: undefined must fuse:\n{undef_cb}");

    let ident_cb = compile(
        r#"
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
declare const myOnError: any;
const app = new Hono();
app.use("/a/*", bodyLimit({ maxSize: 16, onError: myOnError }));
app.post("/a/up", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(ident_cb.contains("__PyrisContext"), "unknown identifier onError must fall back:\n{ident_cb}");

    // Route-level inline bodyLimit at mw_idx == 0 (not in 404 loop) must emit __JSON_200 (kills mut-017)
    let inline_bl_200 = compile(
        r#"
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
const app = new Hono();
app.post("/a/up", bodyLimit({ maxSize: 16, onError: (c) => c.json({ ok: false }) }), (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!inline_bl_200.contains("__PyrisContext"), "expected Zero-Context:\n{inline_bl_200}");
    assert!(inline_bl_200.contains("const __JSON_200 ="), "inline route bodyLimit 200 json onError at mw_idx==0 must emit __JSON_200:\n{inline_bl_200}");

    // RawResponse onError (dynamic init) under outer poweredBy() cannot be inlined in emit_body_limit_error_return -> must fall back (kills mut-005)
    let raw_under_outer = compile(
        r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { bodyLimit } from "hono/body-limit";
declare const init: any;
const app = new Hono();
app.post("/a/up", poweredBy(), bodyLimit({ maxSize: 16, onError: () => new Response("big", init) }), (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        raw_under_outer.contains("__PyrisContext"),
        "RawResponse onError under outer poweredBy() must fall back to __PyrisContext:\n{raw_under_outer}"
    );
}

#[test]
fn request_id_generator_undefined_user_call_and_dynamic_path_404_boundaries() {
    // generator: undefined fuses with crypto.randomUUID; unknown identifier falls back (kills mut-008)
    let undef_gen = compile(
        r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
const app = new Hono();
app.use("*", requestId({ generator: undefined }));
app.get("/", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!undef_gen.contains("__PyrisContext"));
    assert!(undef_gen.contains("crypto.randomUUID()"));

    let ident_gen = compile(
        r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
declare const customGen: any;
const app = new Hono();
app.use("*", requestId({ generator: customGen }));
app.get("/", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(ident_gen.contains("__PyrisContext"), "identifier generator must fall back:\n{ident_gen}");

    // Global requestId with user call on zero-route app sets needs_fetch_try via 404-only global loop (kills mut-010)
    let user_call_rid = compile(
        r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
declare function makeId(): string;
const app = new Hono();
app.use("*", requestId({ generator: () => makeId() }));
export default app;
"#,
    );
    assert!(!user_call_rid.contains("__PyrisContext"));
    assert!(user_call_rid.contains("return __pyris_err(err);"), "user-call global requestId on zero-route app must emit fetch try/catch:\n{user_call_rid}");

    // Dynamic param path with single requestId cannot fuse 404 via simple static prefix (kills mut-018)
    let dyn_path_rid = compile(
        r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
const app = new Hono();
app.use("/tenants/:t/*", requestId({ generator: () => "id1" }));
app.get("/tenants/:t/info", (c) => c.text(c.req.param("t")));
export default app;
"#,
    );
    assert!(
        dyn_path_rid.contains("__PyrisContext"),
        "param-scoped requestId must not take simple static 404 path:\n{dyn_path_rid}"
    );
}

#[test]
fn cache_callback_async_sync_user_call_and_disjoint_404_boundaries() {
    // async arrow returning literal must still await / use __pyris_cache_async (kills mut-019)
    let async_lit_cache = compile(
        r#"
import { Hono } from "hono";
import { cache } from "hono/cache";
const app = new Hono();
app.use("/c/*", cache({ cacheName: async () => "v1" }));
app.get("/c/data", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(!async_lit_cache.contains("__PyrisContext"));
    assert!(
        async_lit_cache.contains("__pyris_cache_async(") && async_lit_cache.contains("await ("),
        "async arrow cacheName returning literal must await inside __pyris_cache_async:\n{async_lit_cache}"
    );

    // Global cache with user call on zero-route app sets needs_fetch_try via 404-only global loop (kills mut-023)
    let user_call_cache = compile(
        r#"
import { Hono } from "hono";
import { cache } from "hono/cache";
declare function makeKey(u: string): string;
const app = new Hono();
app.use("*", cache({ cacheName: "v1", keyGenerator: (c) => makeKey(c.req.url) }));
export default app;
"#,
    );
    assert!(!user_call_cache.contains("__PyrisContext"));
    assert!(user_call_cache.contains("return __pyris_err(err);"), "user-call global cache on zero-route app must emit fetch try/catch:\n{user_call_cache}");

    // Single disjoint scoped cache alongside another disjoint scoped mw fuses 404 (kills mut-011)
    let single_disjoint_cache = compile(
        r#"
import { Hono } from "hono";
import { cache } from "hono/cache";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("/c/*", cache({ cacheName: "v1" }));
app.use("/b/*", poweredBy());
app.get("/c/data", (c) => c.text("ok"));
app.get("/b/data", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        !single_disjoint_cache.contains("__PyrisContext"),
        "single disjoint scoped cache should fuse 404:\n{single_disjoint_cache}"
    );

    // Two cache handlers in the same app.use() on 404-only prefix must NOT fuse on 404 (kills mut-024)
    let two_same_use_caches = compile(
        r#"
import { Hono } from "hono";
import { cache } from "hono/cache";
const app = new Hono();
app.use("/c/*", cache({ cacheName: "v1" }), cache({ cacheName: "v2" }));
app.get("/other", (c) => c.text("ok"));
export default app;
"#,
    );
    assert!(
        two_same_use_caches.contains("__PyrisContext"),
        "two cache handlers in the same app.use() must fall back on 404:\n{two_same_use_caches}"
    );
}
