//! Cycle 76 (@yusaburi seismic audit): Targeted boundary oracle tests for
//! `codegen/middleware_types.rs`, `codegen/analysis_404.rs`, and `codegen/middleware_official.rs`.

use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn custom_guard_at_mw_idx_zero_emits_json_200_const() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/check", async (c, next) => {
  if (c.req.header("x-fast") === "1") {
    return c.json({ ok: true });
  }
  await next();
});
app.get("/check", (c) => c.text("slow"));
export default app;
"#;
    let out = compile_source(src, "c76_guard_mw_idx_zero.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "custom guard returning c.json at mw_idx 0 must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__JSON_200"),
        "expected __JSON_200 const for mw_idx == 0 status-200 JSON guard:\n{}",
        out.code
    );
}

#[test]
fn custom_middleware_multiple_distinct_set_var_keys_both_collected() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/multi", async (c, next) => {
  const a = c.req.header("x-a") ?? "da";
  const b = c.req.header("x-b") ?? "db";
  c.set("firstKey", a);
  c.set("secondKey", b);
  await next();
});
app.get("/multi", (c) => {
  const x = c.get("firstKey");
  const y = c.get("secondKey");
  return c.text(`${x}:${y}`);
});
export default app;
"#;
    let out = compile_source(src, "c76_multi_set_var_keys.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "custom middleware setting two distinct keys must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("x-a") && out.code.contains("x-b"),
        "both x-a and x-b header reads must be fused into generated code:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("c.get(\"secondKey\")"),
        "secondKey must be collected and substituted, not left as c.get():\n{}",
        out.code
    );
}

#[test]
fn same_static_path_nested_404_middlewares_fuse_alongside_unfused_sibling() {
    let src = r#"
import { Hono } from "hono";
import { etag } from "hono/etag";
const app = new Hono();
app.use("/other/*", etag());
app.use("/admin", async (c, next) => {
  if (!c.req.header("x-admin")) return c.text("denied", 403);
  await next();
});
app.use("/admin", async (c, next) => {
  await next();
  c.header("x-admin-layer", "2");
});
app.get("/health", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "c76_same_static_path_404.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.code.contains("x-admin-layer"),
        "expected fused /admin 404 middleware header in generated code:\n{}",
        out.code
    );
}

#[test]
fn etag_generate_digest_and_const_retained_headers_fuse_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { etag } from "hono/etag";
const RETAINED = ["ETag", "X-Custom"] as const;
function myHash(body: Uint8Array) { return body.buffer; }
const app = new Hono();
app.use("/arrow/*", etag({ generateDigest: (body) => crypto.subtle.digest("SHA-256", body) }));
app.get("/arrow/a", (c) => c.text("static-body"));
app.use("/method/*", etag({
  weak: true,
  retainedHeaders: RETAINED,
  async generateDigest(body) { return crypto.subtle.digest("SHA-256", body); },
}));
app.get("/method/a", (c) => c.text("method-body"));
app.use("/named/*", etag({ generateDigest: myHash }));
app.get("/named/a", (c) => c.text("named-body"));
export default app;
"#;
    let out = compile_source(src, "c113_etag_generate_digest.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "etag({{ generateDigest }}) routes must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/etag"),
        "hono/etag import should be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_etag(")
            && out.code.contains("async function(body)")
            && out.code.contains(r#"["etag", "x-custom"]"#)
            && out.code.contains("function myHash("),
        "expected custom digest callback, async method shorthand, folded retainedHeaders, and kept helper:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("__pyris_etag_match("),
        "compile-time SHA-1 fast path must be bypassed when generateDigest is custom:\n{}",
        out.code
    );
}

#[test]
fn etag_generate_digest_rejects_call_expression_and_generator_method_safely() {
    let src = r#"
import { Hono } from "hono";
import { etag } from "hono/etag";
function makeDigest() { return (b: Uint8Array) => b.buffer; }
const app = new Hono();
app.use("/call/*", etag({ generateDigest: makeDigest() }));
app.get("/call/a", (c) => c.text("a"));
app.use("/gen/*", etag({ *generateDigest(b: Uint8Array) { yield b; } } as any));
app.get("/gen/a", (c) => c.text("b"));
export default app;
"#;
    let out = compile_source(src, "c113_etag_reject.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "call expression and generator method generateDigest must fall back safely"
    );
    assert_eq!(out.report.fused_middlewares, 0);
}

#[test]
fn language_detector_convert_detected_language_and_const_options_fuse_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { languageDetector } from "hono/language";
const SUPPORTED = ["en", "ja"] as const;
const FALLBACK = "en";
function mapLocale(l: string) { return l.replace("_", "-"); }
const app = new Hono();
app.use("/a/*", languageDetector({
  supportedLanguages: SUPPORTED as unknown as string[],
  fallbackLanguage: FALLBACK,
  caches: false,
  convertDetectedLanguage: (l) => l.replace("_", "-"),
}));
app.get("/a/hi", (c) => c.text(c.get("language")));
app.use("/b/*", languageDetector({
  supportedLanguages: ["en", "ja"],
  fallbackLanguage: "en",
  caches: false,
  convertDetectedLanguage(l) { return mapLocale(l); },
}));
app.get("/b/hi", (c) => c.text(c.get("language")));
export default app;
"#;
    let out = compile_source(src, "c114_lang_convert.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "languageDetector({{ convertDetectedLanguage }}) must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/language"),
        "hono/language import should be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_detect_lang(")
            && out.code.contains("function(l)")
            && out.code.contains("function mapLocale("),
        "expected custom converter, method shorthand, and kept helper:\n{}",
        out.code
    );
}

#[test]
fn language_detector_convert_detected_language_rejects_async_and_call_safely() {
    let src = r#"
import { Hono } from "hono";
import { languageDetector } from "hono/language";
function makeConv() { return (l: string) => l; }
const app = new Hono();
app.use("/async/*", languageDetector({
  supportedLanguages: ["en", "ja"],
  fallbackLanguage: "en",
  convertDetectedLanguage: async (l) => l,
} as any));
app.get("/async/hi", (c) => c.text(c.get("language")));
app.use("/call/*", languageDetector({
  supportedLanguages: ["en", "ja"],
  fallbackLanguage: "en",
  convertDetectedLanguage: makeConv(),
}));
app.get("/call/hi", (c) => c.text(c.get("language")));
export default app;
"#;
    let out = compile_source(src, "c114_lang_reject.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "async and call-expression convertDetectedLanguage must fall back safely"
    );
    assert_eq!(out.report.fused_middlewares, 0);
}

#[test]
fn jwk_dynamic_keys_and_jwks_uri_callbacks_fuse_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { jwk } from "hono/jwk";
import { some } from "hono/combine";
function getKeys(t: string | undefined) { return t ? [] : []; }
const app = new Hono();
app.use("/a/*", jwk({
  keys: (c) => getKeys(c.req.header("x-tenant")),
  alg: ["ES256"],
}));
app.get("/a/hi", (c) => c.json(c.get("jwtPayload")));
app.use("/b/*", jwk({
  async jwks_uri(c) { return "https://example.com/" + (c.req.header("x-tenant") ?? "a"); },
  alg: ["RS256"],
}));
app.get("/b/hi", (c) => c.json(c.get("jwtPayload")));
app.use("/c/*", some(
  jwk({ keys: async (c) => getKeys(c.req.header("x-t")), alg: ["ES256"] }),
  jwk({ jwks_uri: (c) => "https://example.com/jwks.json", alg: ["RS256"] }),
));
app.get("/c/hi", (c) => c.json(c.get("jwtPayload")));
export default app;
"#;
    let out = compile_source(src, "c115_jwk_dynamic.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "jwk dynamic keys/jwks_uri callbacks must stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/jwk") && !out.code.contains("hono/combine"),
        "hono/jwk and hono/combine imports should be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_jwk_verify(")
            && out.code.contains("instanceof Error && __je.constructor === Error")
            && out.code.contains("function getKeys("),
        "expected __pyris_jwk_verify, Error rethrow guard, and retained helper:\n{}",
        out.code
    );
}

#[test]
fn jwk_dynamic_callbacks_reject_unsafe_forms_safely() {
    let src = r#"
import { Hono } from "hono";
import { jwk } from "hono/jwk";
function loadKeys(c: any) { return [c.req.url]; }
const app = new Hono();
app.use("/ident/*", jwk({ keys: loadKeys, alg: ["ES256"] }));
app.get("/ident/hi", (c) => c.text("ok"));
app.use("/gen/*", jwk({ *keys() { yield []; }, alg: ["ES256"] } as any));
app.get("/gen/hi", (c) => c.text("ok"));
app.use("/ctx/*", jwk({ jwks_uri: (c) => String(c.res.status), alg: ["RS256"] }));
app.get("/ctx/hi", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "c115_jwk_reject.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "named-fn, generator, and unsupported-ctx jwk callbacks must fall back safely"
    );
    assert_eq!(out.report.fused_middlewares, 0);
}

#[test]
fn yusaburi_c116_kill_c113_c115_boundary_mutants() {
    // 1. Kills mut-001 (dispatch_chain.rs:339) & mut-004 (dispatch_not_found.rs:363):
    //    Single jwt_auths guard must promote jwtPayload to `__pyris_jwt_0` (NOT `__pyris_jwt_0_0`)
    //    on both matched routes and laminar unified 404 middleware chains.
    let src_jwt_var = r#"
import { Hono } from "hono";
import { jwk } from "hono/jwk";
const app = new Hono();
app.use("*", jwk({ keys: (c) => [], alg: ["ES256"] }));
app.use("/api/*", async (c, next) => {
  c.header("x-sub", String((c.get("jwtPayload") as any)?.sub ?? ""));
  await next();
});
app.get("/api/ok", (c) => c.json({ p: c.get("jwtPayload") }));
export default app;
"#;
    let out_jwt = compile_source(src_jwt_var, "c116_jwt_var.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_jwt.report.context_eliminated,
        "laminar jwk + c.get(jwtPayload) must stay Zero-Context:\n{}",
        out_jwt.code
    );
    assert!(
        out_jwt.code.contains("__pyris_jwt_0"),
        "matched route & 404 chain must reference __pyris_jwt_0:\n{}",
        out_jwt.code
    );
    assert!(
        !out_jwt.code.contains("__pyris_jwt_0_0"),
        "single jwt_auths guard must not emit __pyris_jwt_0_0:\n{}",
        out_jwt.code
    );

    // 2. Kills mut-006 (middleware_auth.rs:845 getter method),
    //    mut-007 (middleware_auth.rs:901 keys: loadKeys + jwks_uri),
    //    mut-011 (middleware_auth.rs:1065 missing keys & jwks_uri with alg).
    let src_jwk_reject = r#"
import { Hono } from "hono";
import { jwk } from "hono/jwk";
function loadKeys(c: any) { return [c.req.url]; }
const app = new Hono();
app.use("/getter/*", jwk({ get keys() { return []; }, alg: ["ES256"] } as any));
app.get("/getter/hi", (c) => c.text("ok"));
app.use("/ident-uri/*", jwk({ keys: loadKeys, jwks_uri: "https://example.com/jwks", alg: ["ES256"] } as any));
app.get("/ident-uri/hi", (c) => c.text("ok"));
app.use("/no-keys/*", jwk({ alg: ["ES256"] } as any));
app.get("/no-keys/hi", (c) => c.text("ok"));
export default app;
"#;
    let out_jwk_rej = compile_source(src_jwk_reject, "c116_jwk_rej.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert_eq!(
        out_jwk_rej.report.fused_middlewares, 0,
        "getter keys, named keys+jwks_uri, and alg-only jwk must all fall back safely:\n{}",
        out_jwk_rej.code
    );

    // 3. Kills mut-019 (middleware_official.rs:52 undefined & void 0) and
    //    mut-020 (middleware_official.rs:60 async fn expr in etag & sync fn expr in languageDetector).
    let src_cb_ok = r#"
import { Hono } from "hono";
import { etag } from "hono/etag";
import { languageDetector } from "hono/language";
const app = new Hono();
app.use("/u1/*", etag({ generateDigest: undefined }));
app.get("/u1/hi", (c) => c.text("ok"));
app.use("/u2/*", etag({ generateDigest: void 0 }));
app.get("/u2/hi", (c) => c.text("ok"));
app.use("/efn/*", etag({ generateDigest: async function(b) { return b; } }));
app.get("/efn/hi", (c) => c.text("ok"));
app.use("/lfn/*", languageDetector({
  supportedLanguages: ["en", "ja"],
  fallbackLanguage: "en",
  convertDetectedLanguage: function(l) { return l.toLowerCase(); },
}));
app.get("/lfn/hi", (c) => c.text(c.get("language")));
export default app;
"#;
    let out_cb_ok = compile_source(src_cb_ok, "c116_cb_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_cb_ok.report.context_eliminated,
        "undefined, void 0, async function etag, and sync function languageDetector must fuse:\n{}",
        out_cb_ok.code
    );
    assert_eq!(out_cb_ok.report.fused_middlewares, 4);

    // 4. Kills mut-018 (middleware_official.rs:52 non-void unary expr) and
    //    mut-021 (middleware_official.rs:60 generator fn expr in etag & async fn expr in languageDetector).
    let src_cb_rej = r#"
import { Hono } from "hono";
import { etag } from "hono/etag";
import { languageDetector } from "hono/language";
const app = new Hono();
app.use("/unary/*", etag({ generateDigest: !0 } as any));
app.get("/unary/hi", (c) => c.text("ok"));
app.use("/gen/*", etag({ generateDigest: function*(b) { yield b; } } as any));
app.get("/gen/hi", (c) => c.text("ok"));
app.use("/lasync/*", languageDetector({
  supportedLanguages: ["en", "ja"],
  fallbackLanguage: "en",
  convertDetectedLanguage: async function(l) { return l; },
} as any));
app.get("/lasync/hi", (c) => c.text(c.get("language")));
export default app;
"#;
    let out_cb_rej = compile_source(src_cb_rej, "c116_cb_rej.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert_eq!(
        out_cb_rej.report.fused_middlewares, 0,
        "non-void unary, generator fn expr, and async fn expr in languageDetector must fall back:\n{}",
        out_cb_rej.code
    );
}

#[test]
fn append_trailing_slash_skip_fuses_and_rejects_unsafe() {
    let src_ok = r#"
import { Hono } from "hono";
import { appendTrailingSlash } from "hono/trailing-slash";
const cfg = { check: (p: string) => p.endsWith(".png") };
const app = new Hono();
app.use("/a/*", appendTrailingSlash({ skip: (p) => p.includes(".") }));
app.get("/a/home/", (c) => c.text("a"));
app.use("/b/*", appendTrailingSlash({ alwaysRedirect: true, skip: function(p) { return p.endsWith(".css"); } }));
app.get("/b/*", (c) => c.text("b"));
app.use("/c/*", appendTrailingSlash({ skip(p) { return p.endsWith(".js"); } }));
app.get("/c/home/", (c) => c.text("c"));
app.use("/d/*", appendTrailingSlash({ skip: cfg.check }));
app.get("/d/home/", (c) => c.text("d"));
app.use("/e/*", appendTrailingSlash({ alwaysRedirect: void 0, skip: void 0 }));
app.get("/e/home/", (c) => c.text("e"));
export default app;
"#;
    let out_ok = compile_source(src_ok, "c117_ts_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert_eq!(out_ok.report.fused_middlewares, 5);
    assert!(out_ok.report.context_eliminated);
    assert!(!out_ok.code.contains("hono/trailing-slash"));
    assert!(
        out_ok.code.contains("cfg.check"),
        "static member expression skip helper must be retained:\n{}",
        out_ok.code
    );

    let src_rej = r#"
import { Hono } from "hono";
import { appendTrailingSlash, trimTrailingSlash } from "hono/trailing-slash";
const makeSkip = () => (p: string) => p.includes(".");
const app = new Hono();
app.use("/async/*", appendTrailingSlash({ skip: async (p) => p.includes(".") } as any));
app.get("/async/home/", (c) => c.text("a"));
app.use("/call/*", appendTrailingSlash({ skip: makeSkip() }));
app.get("/call/home/", (c) => c.text("b"));
app.use("/gen/*", appendTrailingSlash({ *skip(p: string) { yield p; } } as any));
app.get("/gen/home/", (c) => c.text("c"));
app.use("/trim/*", trimTrailingSlash({ skip: (p: string) => p.includes(".") } as any));
app.get("/trim/home", (c) => c.text("d"));
export default app;
"#;
    let out_rej = compile_source(src_rej, "c117_ts_rej.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert_eq!(
        out_rej.report.fused_middlewares, 0,
        "async skip, call expr skip, generator method skip, and trimTrailingSlash skip must fall back:\n{}",
        out_rej.code
    );
}

#[test]
fn cache_on_cache_not_available_fuses_and_rejects_unsafe() {
    let src_ok = r#"
import { Hono } from "hono";
import { cache } from "hono/cache";
const CC = "public, max-age=120";
const VARY_ARR = ["Accept-Encoding", "Accept-Language"];
const VARY_STR = "Accept";
const logReason = (reason: string) => { console.log(reason); };
const reporter = { warn: (reason: string) => { console.warn(reason); } };
const app = new Hono();
app.use("/a/*", cache({ cacheName: "a", cacheControl: CC, vary: VARY_ARR, onCacheNotAvailable: (r) => { console.log(r); } }));
app.get("/a/1", (c) => c.text("a"));
app.use("/b/*", cache({ cacheName: "b", vary: VARY_STR, onCacheNotAvailable: function(r) { console.log(r); } }));
app.get("/b/1", (c) => c.text("b"));
app.use("/c/*", cache({ cacheName: "c", onCacheNotAvailable(r) { console.log(r); } }));
app.get("/c/1", (c) => c.text("c"));
app.use("/d/*", cache({ cacheName: "d", onCacheNotAvailable: logReason }));
app.get("/d/1", (c) => c.text("d"));
app.use("/e/*", cache({ cacheName: "e", onCacheNotAvailable: reporter.warn }));
app.get("/e/1", (c) => c.text("e"));
app.use("/f/*", cache({ cacheName: "f", onCacheNotAvailable: false }));
app.get("/f/1", (c) => c.text("f"));
app.use("/g/*", cache({ cacheName: "g", onCacheNotAvailable: undefined }));
app.get("/g/1", (c) => c.text("g"));
app.use("/h/*", cache({ cacheName: "h", onCacheNotAvailable: void 0 }));
app.get("/h/1", (c) => c.text("h"));
export default app;
"#;
    let out_ok = compile_source(src_ok, "c118_cache_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert_eq!(out_ok.report.fused_middlewares, 8);
    assert!(out_ok.report.context_eliminated);
    assert!(!out_ok.code.contains("\"hono/cache\""));
    assert!(
        out_ok.code.contains("reporter.warn") && out_ok.code.contains("logReason"),
        "onCacheNotAvailable helpers must be retained:\n{}",
        out_ok.code
    );
    assert!(
        out_ok.code.contains("public, max-age=120") && out_ok.code.contains("Accept-Language"),
        "const cacheControl and vary array must be folded:\n{}",
        out_ok.code
    );

    let src_rej = r#"
import { Hono } from "hono";
import { cache } from "hono/cache";
const makeWarn = () => (r: string) => console.log(r);
const app = new Hono();
app.use("/async/*", cache({ cacheName: "a", onCacheNotAvailable: async (r) => { console.log(r); } } as any));
app.get("/async/1", (c) => c.text("a"));
app.use("/call/*", cache({ cacheName: "b", onCacheNotAvailable: makeWarn() }));
app.get("/call/1", (c) => c.text("b"));
app.use("/gen/*", cache({ cacheName: "c", *onCacheNotAvailable(r: string) { yield r; } } as any));
app.get("/gen/1", (c) => c.text("c"));
app.use("/true/*", cache({ cacheName: "d", onCacheNotAvailable: true } as any));
app.get("/true/1", (c) => c.text("d"));
app.use("/star/*", cache({ cacheName: "e", vary: "*" }));
app.get("/star/1", (c) => c.text("e"));
export default app;
"#;
    let out_rej = compile_source(src_rej, "c118_cache_rej.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert_eq!(
        out_rej.report.fused_middlewares, 0,
        "async/call/generator/true onCacheNotAvailable and vary='*' must fall back:\n{}",
        out_rej.code
    );
}
