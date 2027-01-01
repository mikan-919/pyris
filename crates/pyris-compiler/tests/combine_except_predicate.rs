use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn combine_except_predicate_mixed_array_dynamic_overlap_and_multi_guard_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except, some } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";

const app = new Hono();

// 1. Predicate function except((c) => c.req.method === "GET", bearerAuth)
app.use("/cond/*", except((c) => c.req.method === "GET", bearerAuth({ token: "sec1" })));
app.get("/cond/read", (c) => c.text("read"));
app.post("/cond/write", (c) => c.text("write"));

// 2. Mixed array [string path, predicate fn]
app.use(
  "/mix/*",
  except(["/mix/public/*", (c) => c.req.header("x-internal") === "1"], bearerAuth({ token: "sec2" }))
);
app.get("/mix/public/info", (c) => c.text("pub"));
app.get("/mix/private", (c) => c.text("priv"));

// 3. String path except overlapping a dynamic route `/dyn/:section/*`
app.use("/dyn/*", except("/dyn/public/*", bearerAuth({ token: "sec3" })));
app.get("/dyn/:section/item", (c) => c.json({ section: c.req.param("section") }));

// 4. Multi-guard except(pred, guard1, guard2)
app.use(
  "/multi/*",
  except(
    (c) => c.req.header("x-bypass") === "yes",
    bearerAuth({ token: "sec4" }),
    basicAuth({ username: "admin", password: "pw" })
  )
);
app.get("/multi/secret", (c) => c.text("ok"));

// 5. Nested some() inside predicate except
app.use(
  "/nested/*",
  except(
    (c) => c.req.method === "GET",
    some(bearerAuth({ token: "sec5" }), basicAuth({ username: "u", password: "p" }))
  )
);
app.get("/nested/open", (c) => c.text("open"));
app.post("/nested/lock", (c) => c.text("lock"));

export default app;
"#;

    let out = compile_source(src, "combine_except_pred.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context for all predicate/mixed/dynamic-overlap/multi-guard except() routes:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/combine"),
        "expected hono/combine import to be pruned:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/bearer-auth") && !out.code.contains("hono/basic-auth"),
        "expected hono/bearer-auth and hono/basic-auth imports to be pruned:\n{}",
        out.code
    );
}

#[test]
fn combine_except_predicate_with_powered_by_secure_headers_request_id_and_custom_post_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { requestId } from "hono/request-id";

const app = new Hono();
app.use("/hdr/*", except((c) => c.req.method === "POST", poweredBy({ serverName: "Pyris" })));
app.use("/sec/*", except(["/sec/raw", (c) => c.req.header("x-no-sec") === "1"], secureHeaders()));
app.use("/rid/*", except((c) => c.req.header("x-no-rid") === "1", requestId()));
app.use("/post/*", except((c) => c.req.method === "POST", async (c, next) => {
  await next();
  c.header("x-custom-post", "ok");
}));
app.get("/hdr/a", (c) => c.text("a"));
app.post("/hdr/b", (c) => c.text("b"));
app.get("/sec/raw", (c) => c.text("raw"));
app.get("/sec/on", (c) => c.text("on"));
app.get("/rid/info", (c) => c.json({ id: c.get("requestId") }));
app.get("/post/a", (c) => c.text("a"));
app.post("/post/b", (c) => c.text("b"));
export default app;
"#;
    let out = compile_source(src, "combine_except_hdr_rid.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context for predicate except() with poweredBy/secureHeaders/requestId/customPost:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/combine")
            && !out.code.contains("hono/powered-by")
            && !out.code.contains("hono/secure-headers")
            && !out.code.contains("hono/request-id"),
        "expected all fused middleware imports to be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_req_id_opt"),
        "expected optional requestId variable __pyris_req_id_opt for conditional requestId:\n{}",
        out.code
    );
}

#[test]
fn combine_except_predicate_with_unsupported_middleware_falls_back_safely() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { externalMiddleware } from "./external";

const app = new Hono();
app.use("/ext/*", except((c) => c.req.method === "POST", externalMiddleware()));
app.get("/ext/a", (c) => c.text("a"));
app.post("/ext/b", (c) => c.text("b"));
export default app;
"#;
    let out = compile_source(src, "combine_except_fb.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "expected safe fallback for predicate except() wrapping unsupported middleware:\n{}",
        out.code
    );
}

#[test]
fn combine_except_predicate_with_trailing_slash_and_language_detector_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { trimTrailingSlash, appendTrailingSlash } from "hono/trailing-slash";
import { languageDetector } from "hono/language";

const app = new Hono();
app.use("/t1/*", except((c) => c.req.header("x-keep") === "1", trimTrailingSlash()));
app.use("/t2/*", except(["/t2/raw", (c) => c.req.query("no") === "1"], appendTrailingSlash({ alwaysRedirect: true })));
app.use(
  "/l1/*",
  except(
    (c) => c.req.header("x-no-lang") === "1",
    languageDetector({ supportedLanguages: ["en", "ja"], fallbackLanguage: "en", caches: ["cookie"] })
  )
);
app.get("/t1/a", (c) => c.text("a"));
app.get("/t2/b/", (c) => c.text("b"));
app.get("/t2/raw", (c) => c.text("raw"));
app.get("/l1/hi", (c) => c.json({ lang: c.get("language") }));
export default app;
"#;
    let out = compile_source(src, "combine_except_ts_lang.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for except() + trailingSlash/languageDetector:\n{}",
        out.code
    );
    assert!(!out.code.contains("hono/combine"));
    assert!(!out.code.contains("hono/trailing-slash"));
    assert!(!out.code.contains("hono/language"));
    assert!(
        out.code.contains("__pyris_lang_opt"),
        "expected optional __pyris_lang_opt binding for conditional languageDetector:\n{}",
        out.code
    );
}

#[test]
fn combine_except_predicate_with_cors_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { cors } from "hono/cors";

const app = new Hono();
app.use("/c1/*", except((c) => c.req.header("x-no-cors") === "1", cors({ origin: "*" })));
app.use("/c2/*", except(["/c2/raw", (c) => c.req.query("nocors") === "1"], cors({
  origin: "https://app.example.com",
  credentials: true,
})));
app.use("/c3/*", except((c) => c.req.header("x-bypass") === "1", cors({
  origin: (origin) => origin.endsWith(".ok.test") ? origin : "",
})));
app.get("/c1/a", (c) => c.json({ ok: 1 }));
app.get("/c2/raw", (c) => c.text("raw"));
app.get("/c2/b", (c) => c.text("b"));
app.get("/c3/c", (c) => c.text("c"));
export default app;
"#;
    let out = compile_source(src, "combine_except_cors.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for except() + cors():\n{}",
        out.code
    );
    assert!(!out.code.contains("hono/combine"));
    assert!(!out.code.contains("hono/cors"));
    assert!(
        out.code.contains("__pyris_cors_skip"),
        "expected __pyris_cors_skip guard for conditional cors():\n{}",
        out.code
    );
}

#[test]
fn combine_except_predicate_multi_middleware_and_nested_every_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except, every } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { timing } from "hono/timing";
import { etag } from "hono/etag";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { prettyJSON } from "hono/pretty-json";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
app.use(
  "/m1/*",
  except((c) => c.req.header("x-raw") === "1", timing(), etag(), poweredBy(), secureHeaders())
);
app.use(
  "/m2/*",
  except(
    ["/m2/public", (c) => c.req.query("skip") === "1"],
    cors({ origin: "*" }),
    requestId(),
    prettyJSON({ force: true })
  )
);
app.use(
  "/m3/*",
  except((c) => c.req.header("x-bypass") === "1", bearerAuth({ token: "s3cr3t" }), poweredBy())
);
app.use(
  "/m4/*",
  except((c) => c.req.header("x-no-hdr") === "1", every(poweredBy(), secureHeaders()))
);
app.get("/m1/a", (c) => c.text("a"));
app.get("/m2/public", (c) => c.json({ ok: 1 }));
app.get("/m2/b", (c) => c.json({ id: c.get("requestId") }));
app.get("/m3/c", (c) => c.text("c"));
app.get("/m4/d", (c) => c.text("d"));
export default app;
"#;
    let out = compile_source(src, "combine_except_multi.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for multi-middleware except() and nested every():\n{}",
        out.code
    );
    assert!(!out.code.contains("hono/combine"));
    assert!(!out.code.contains("hono/powered-by"));
    assert!(!out.code.contains("hono/secure-headers"));
    assert!(!out.code.contains("hono/timing"));
    assert!(!out.code.contains("hono/etag"));
    assert!(!out.code.contains("hono/cors"));
    assert!(!out.code.contains("hono/request-id"));
    assert!(!out.code.contains("hono/pretty-json"));
    assert!(!out.code.contains("hono/bearer-auth"));
}

#[test]
fn combine_except_predicate_post_before_throw_or_cors_falls_back_safely() {
    let src_throw = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
app.use("/t/*", except((c) => c.req.header("x-skip") === "1", poweredBy(), bearerAuth({ token: "tok" })));
app.get("/t/a", (c) => c.text("a"));
export default app;
"#;
    let out_throw = compile_source(src_throw, "combine_except_pbt.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_throw.report.context_eliminated,
        "expected safe fallback when dynamic post middleware precedes throwing guard inside except():\n{}",
        out_throw.code
    );

    let src_cors = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { cors } from "hono/cors";

const app = new Hono();
app.use("/c/*", except((c) => c.req.header("x-skip") === "1", poweredBy(), cors({ origin: "*" })));
app.get("/c/a", (c) => c.text("a"));
export default app;
"#;
    let out_cors = compile_source(src_cors, "combine_except_pbc.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_cors.report.context_eliminated,
        "expected safe fallback when dynamic post middleware precedes cors() inside except():\n{}",
        out_cors.code
    );
}

#[test]
fn combine_nested_except_and_some_except_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except, every, some } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";

const app = new Hono();
app.use(
  "/a/*",
  except(
    (c) => c.req.header("x-outer") === "1",
    except((c) => c.req.header("x-inner") === "1", poweredBy(), every(secureHeaders()))
  )
);
app.use(
  "/b/*",
  some(
    except((c) => c.req.header("x-free") === "1", bearerAuth({ token: "t" })),
    basicAuth({ username: "u", password: "p" })
  )
);
app.get("/a/1", (c) => c.text("a"));
app.get("/b/1", (c) => c.text("b"));
export default app;
"#;
    let out = compile_source(src, "combine_nested_except.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for nested except() and some(except(...)):\n{}",
        out.code
    );
    assert!(!out.code.contains("hono/combine"));
    assert!(!out.code.contains("hono/powered-by"));
    assert!(!out.code.contains("hono/secure-headers"));
    assert!(!out.code.contains("hono/bearer-auth"));
    assert!(!out.code.contains("hono/basic-auth"));
}

#[test]
fn combine_nested_except_unsound_or_async_falls_back_safely() {
    let src_pbt = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
app.use(
  "/p/*",
  except(
    (c) => c.req.header("x-outer") === "1",
    poweredBy(),
    except((c) => c.req.header("x-inner") === "1", bearerAuth({ token: "t" }))
  )
);
app.get("/p/1", (c) => c.text("p"));
export default app;
"#;
    let out_pbt = compile_source(src_pbt, "combine_nested_pbt.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_pbt.report.context_eliminated,
        "expected safe fallback when post middleware precedes nested except(guard):\n{}",
        out_pbt.code
    );

    let src_async = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use(
  "/q/*",
  except(
    (c) => c.req.header("x-outer") === "1",
    except(async (c) => c.req.header("x-inner") === "1", poweredBy())
  )
);
app.get("/q/1", (c) => c.text("q"));
export default app;
"#;
    let out_async = compile_source(src_async, "combine_nested_async.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_async.report.context_eliminated,
        "expected safe fallback when nested except has async predicate:\n{}",
        out_async.code
    );
}

#[test]
fn combine_except_cache_and_method_override_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { cache } from "hono/cache";
import { methodOverride } from "hono/method-override";

const app = new Hono();
app.use(
  "/ca/*",
  except(
    ["/ca/live", (c) => c.req.header("x-nocache") === "1"],
    cache({ cacheName: "my-cache", cacheControl: "max-age=60" })
  )
);
app.use(
  "/mo/*",
  except(
    (c) => c.req.header("x-skip-mo") === "1",
    methodOverride({ app, header: "X-HTTP-Method-Override" })
  )
);
app.get("/ca/item", (c) => c.text("cached"));
app.get("/ca/live", (c) => c.text("live"));
app.post("/mo/item", (c) => c.text("post"));
app.delete("/mo/item", (c) => c.text("del"));
export default app;
"#;
    let out = compile_source(src, "combine_except_cache_mo.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for except(cond, cache) and except(cond, methodOverride):\n{}",
        out.code
    );
    assert!(!out.code.contains("\"hono/combine\""));
    assert!(!out.code.contains("\"hono/cache\""));
    assert!(!out.code.contains("\"hono/method-override\""));
}

#[test]
fn combine_except_custom_pre_and_post_mw_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { HTTPException } from "hono/http-exception";

const app = new Hono<{ Variables: { role?: string; trace?: string } }>();

app.use(
  "/g1/*",
  except((c) => c.req.header("x-bypass") === "1", async (c, next) => {
    if (c.req.header("x-key") !== "ok") return c.text("denied", 403);
    await next();
  })
);
app.use(
  "/g2/*",
  except(["/g2/public", (c) => c.req.query("skip") === "1"], async (c, next) => {
    c.set("role", "member");
    await next();
  })
);
app.use(
  "/g3/*",
  except((c) => c.req.header("x-skip-both") === "1", async (c, next) => {
    const tag = c.req.header("x-tag") ?? "def";
    c.set("trace", tag);
    if (tag === "block") throw new HTTPException(401, { message: "blocked" });
    await next();
    c.header("X-Traced", tag);
  })
);
app.use(
  "/g4/*",
  except(
    (c) => c.req.header("x-open") === "1",
    bearerAuth({ verifyToken: (token) => token === "secret-cb" })
  )
);

app.get("/g1/data", (c) => c.text("ok1"));
app.get("/g2/public", (c) => c.json({ role: c.get("role") }));
app.get("/g2/private", (c) => c.json({ role: c.get("role") }));
app.get("/g3/item", (c) => c.json({ trace: c.get("trace") ?? "none" }));
app.get("/g4/item", (c) => c.text("ok4"));
export default app;
"#;
    let out = compile_source(src, "combine_except_custom_mw.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for except(cond, customPreMw / customPrePostMw / bearerAuth verifyToken):\n{}",
        out.code
    );
    assert!(!out.code.contains("\"hono/combine\""));
    assert!(!out.code.contains("\"hono/bearer-auth\""));
}

#[test]
fn combine_some_callback_auth_and_custom_guards_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { some, every, except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { csrf } from "hono/csrf";
import { HTTPException } from "hono/http-exception";

const checkTok = async (t: string) => t === "tok";
const app = new Hono();
app.use(
  "/a/*",
  some(
    bearerAuth({ verifyToken: async (t) => await checkTok(t) }),
    basicAuth({ verifyUser: (u, p) => u === "admin" && p === "pw" }),
  ),
);
app.use(
  "/b/*",
  some(
    csrf({ origin: (o) => o === "https://ok.test" }),
    async (c, next) => {
      if (c.req.header("x-key") !== "k1") throw new HTTPException(401, { message: "bad" });
      await next();
    },
  ),
);
app.use(
  "/c/*",
  some(
    except(
      (c) => c.req.header("x-open") === "1",
      async (c, next) => {
        if (c.req.header("x-a") !== "1") throw new HTTPException(401, { message: "a" });
        await next();
      },
    ),
    every(
      async (c, next) => {
        if (c.req.header("x-b") !== "1") throw new HTTPException(401, { message: "b" });
        await next();
      },
      bearerAuth({ verifyToken: (t) => t === "t2" }),
    ),
  ),
);
app.get("/a/1", (c) => c.text("a"));
app.post("/b/1", (c) => c.text("b"));
app.get("/c/1", (c) => c.text("c"));
export default app;
"#;
    let out = compile_source(src, "combine_some_custom.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for some() with callback auth/csrf/custom guards:\n{}",
        out.code
    );
    assert!(!out.code.contains("\"hono/combine\""));
    assert!(!out.code.contains("\"hono/bearer-auth\""));
    assert!(!out.code.contains("\"hono/basic-auth\""));
    assert!(!out.code.contains("\"hono/csrf\""));
    assert!(!out.code.contains("__pyris_sjwt_"), "should not emit unused jwt var:\n{}", out.code);

    // Cycle 38: custom middleware inside some() that uses c.set() now fuses Zero-Context with promoted variables
    let src_setvar = r#"
import { Hono } from "hono";
import { some } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono<{ Variables: { role?: string } }>();
app.use(
  "/sv/*",
  some(
    async (c, next) => {
      c.set("role", "api");
      await next();
    },
    bearerAuth({ token: "t" }),
  ),
);
app.get("/sv/1", (c) => c.json({ role: c.get("role") }));
export default app;
"#;
    let out_sv = compile_source(src_setvar, "combine_some_setvar.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_sv.report.context_eliminated,
        "expected Zero-Context fusion when some() branch contains c.set():\n{}",
        out_sv.code
    );
    assert!(
        out_sv.code.contains("__pyris_var_"),
        "expected promoted variable for c.set() inside some():\n{}",
        out_sv.code
    );
    assert!(!out_sv.code.contains("\"hono/combine\""));
    assert!(!out_sv.code.contains("\"hono/bearer-auth\""));
}

#[test]
fn custom_pre_next_conditional_if_c_set_fuses_and_conditional_next_falls_back() {
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { role?: string } }>();
app.use("/a/*", async (c, next) => {
  if (c.req.header("x-admin") === "1") {
    c.set("role", "admin");
  } else {
    c.set("role", "user");
  }
  await next();
});
app.get("/a/1", (c) => c.json({ role: c.get("role") }));
export default app;
"#;
    let out_ok = compile_source(src_ok, "cond_if_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for conditional pre-next if/else c.set():\n{}",
        out_ok.code
    );
    assert!(out_ok.code.contains("let __pyris_var_0;"));

    // Soundness: `await next()` inside an `if` branch must safely fall back
    let src_bad = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/b/*", async (c, next) => {
  if (c.req.header("x-go") === "1") {
    await next();
  }
});
app.get("/b/1", (c) => c.text("ok"));
export default app;
"#;
    let out_bad = compile_source(src_bad, "cond_if_next.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_bad.report.context_eliminated,
        "expected safe fallback when await next() is inside an if branch:\n{}",
        out_bad.code
    );
}

#[test]
fn custom_pre_post_let_fusion_and_soundness_fallbacks() {
    // 1. Pre-next + post-next mutable `let` with c.set() snapshot and shared hoisting fuses Zero-Context
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { tier: string } }>();
app.use("/a/*", async (c, next) => {
  let tier = "free";
  if (c.req.header("x-pro") === "1") {
    tier = "pro";
  }
  c.set("tier", tier);
  tier += ":done";
  await next();
  let tag = "ok";
  if (c.res.status >= 400) tag = "err";
  c.header("x-tier", tier);
  c.header("x-tag", tag);
});
app.get("/a/1", (c) => c.json({ tier: c.get("tier") }));
export default app;
"#;
    let out_ok = compile_source(src_ok, "custom_let_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for pre/post mutable let:\n{}",
        out_ok.code
    );
    assert!(
        out_ok.code.contains("const __pyris_var_0 = __pyris_m0_tier;"),
        "c.set() must snapshot mutable let into __pyris_var_0 instead of aliasing:\n{}",
        out_ok.code
    );

    // 2. Soundness: mutating a `const` local or outer global or using `var` must safely fall back
    for (name, src_bad) in [
        (
            "outer_global",
            r#"
import { Hono } from "hono";
let hits = 0;
const app = new Hono();
app.use("/b/*", async (c, next) => { hits++; await next(); });
app.get("/b/1", (c) => c.text(String(hits)));
export default app;
"#,
        ),
        (
            "const_reassign",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/c/*", async (c, next) => { const x = "a"; x = "b"; await next(); });
app.get("/c/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "var_decl",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/d/*", async (c, next) => { var x = "a"; await next(); });
app.get("/d/1", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_try_catch_finally_fusion_and_soundness_fallbacks() {
    // 1. Positive: try/finally wrapping await next() (with c.get in finally), try/catch/finally,
    //    bare catch, and empty finally all fuse to 100% Zero-Context.
    let src_ok = r#"
import { Hono } from "hono";
function audit(s: number) { return String(s); }
const app = new Hono<{ Variables: { reqId: string } }>();
app.use("/a/*", async (c, next) => {
  c.set("reqId", c.req.header("x-id") ?? "none");
  try {
    await next();
  } finally {
    c.header("x-fin", c.get("reqId"));
  }
});
app.use("/b/*", async (c, next) => {
  try {
    await next();
    audit(c.res.status);
  } catch (err) {
    c.header("x-err", String(err));
  } finally {
    c.header("x-done", "1");
  }
});
app.use("/c/*", async (c, next) => {
  try {
    await next();
    c.header("x-in", "1");
  } finally {}
});
app.use("/d/*", async (c, next) => {
  await next();
  try {
    audit(c.res.status);
  } catch {
    c.header("x-bare", "1");
  }
});
app.get("/a/1", (c) => c.text("a"));
app.get("/b/1", (c) => c.text("b"));
app.get("/c/1", (c) => c.text("c"));
app.get("/d/1", (c) => c.text("d"));
export default app;
"#;
    let out_ok = compile_source(src_ok, "custom_try_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for try/catch/finally custom middlewares:\n{}",
        out_ok.code
    );
    assert!(
        out_ok.code.contains("catch (__pyris_m"),
        "expected alpha-renamed catch binding in /b/*:\n{}",
        out_ok.code
    );
    assert!(
        out_ok.code.contains("catch {"),
        "expected bare catch block in /d/*:\n{}",
        out_ok.code
    );
    assert!(
        !out_ok.code.contains("try {  } finally"),
        "pure try {{ await next(); }} finally {{ ... }} should emit finally body directly:\n{}",
        out_ok.code
    );

    // 2. Soundness: pre-next statements inside try, destructured catch param, or duplicate next()
    //    must safely fall back to __PyrisContext.
    for (name, src_bad) in [
        (
            "pre_stmt_in_try",
            r#"
import { Hono } from "hono";
function setup() {}
const app = new Hono();
app.use("/s/*", async (c, next) => { try { setup(); await next(); } finally { c.header("x-f", "1"); } });
app.get("/s/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "early_return_in_try",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/r/*", async (c, next) => {
  try {
    if (c.req.header("x-b") === "1") return c.text("no", 403);
    await next();
  } finally {
    c.header("x-f", "1");
  }
});
app.get("/r/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "destructured_catch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/dc/*", async (c, next) => { try { await next(); } catch ({ message }) { c.header("x-e", String(message)); } });
app.get("/dc/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "next_in_finally",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/nf/*", async (c, next) => { try { await next(); } finally { await next(); } });
app.get("/nf/1", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_pre_next_try_catch_finally_and_soundness_fallbacks() {
    // 1. Positive: async pre-next try/catch with c.set + early return, nested try/catch in if,
    //    and try/finally (without catch) containing throw new HTTPException all fuse to Zero-Context.
    let src_ok = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
async function verify(t: string): Promise<string> {
  if (t === "ok") return "alice";
  throw new Error("bad");
}
const app = new Hono<{ Variables: { user?: string; theme?: string } }>();
app.use("/a/*", async (c, next) => {
  try {
    const u = await verify(c.req.header("x-t") ?? "");
    c.set("user", u);
  } catch (err) {
    return c.json({ err: String(err) }, 401);
  }
  await next();
});
app.use("/b/*", async (c, next) => {
  let theme = "light";
  const raw = c.req.header("x-p");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.theme === "string") theme = parsed.theme;
    } catch {
      theme = "def";
    }
  }
  c.set("theme", theme);
  await next();
});
app.use("/c/*", async (c, next) => {
  let cleaned = false;
  try {
    if (!c.req.header("x-key")) throw new HTTPException(401, { message: "no-key" });
  } finally {
    cleaned = true;
  }
  await next();
  c.header("x-clean", String(cleaned));
});
app.get("/a/1", (c) => c.json({ user: c.get("user") }));
app.get("/b/1", (c) => c.json({ theme: c.get("theme") }));
app.get("/c/1", (c) => c.text("ok"));
export default app;
"#;
    let out_ok = compile_source(src_ok, "custom_pre_try_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for pre-next try/catch/finally:\n{}",
        out_ok.code
    );
    assert!(
        out_ok.code.contains("catch (__pyris_m"),
        "expected alpha-renamed catch binding in /a/*:\n{}",
        out_ok.code
    );
    assert!(
        out_ok.code.contains("catch {"),
        "expected bare catch block in /b/*:\n{}",
        out_ok.code
    );

    // 2. Soundness: throw HTTPException inside try WITH catch, destructured catch param,
    //    or await next() inside catch must safely fall back.
    for (name, src_bad) in [
        (
            "throw_in_try_with_catch",
            r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
const app = new Hono<{ Variables: { u?: string } }>();
app.use("/x/*", async (c, next) => {
  try {
    if (c.req.header("x-f") === "1") throw new HTTPException(401, { message: "no" });
    c.set("u", "ok");
  } catch (e) {
    c.set("u", "caught");
  }
  await next();
});
app.get("/x/1", (c) => c.json({ u: c.get("u") }));
export default app;
"#,
        ),
        (
            "destructured_pre_catch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/y/*", async (c, next) => {
  try {
    JSON.parse(c.req.header("x-j") ?? "");
  } catch ({ message }) {
    return c.text(String(message), 400);
  }
  await next();
});
app.get("/y/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "next_in_pre_catch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/z/*", async (c, next) => {
  try {
    JSON.parse(c.req.header("x-j") ?? "");
  } catch {
    await next();
  }
  await next();
});
app.get("/z/1", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_pre_and_post_switch_fusion_and_soundness_fallbacks() {
    let ok_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/s/*", async (c, next) => {
  const tier = c.req.header("x-tier") ?? "free";
  let limit = "10";
  switch (tier) {
    case "pro":
    case "enterprise":
      limit = "1000";
      c.set("plan", "paid");
      break;
    case "banned":
      return c.json({ error: "banned" }, 403);
    default:
      c.set("plan", "free");
  }
  await next();
  switch (limit) {
    case "1000":
      c.header("x-tier-class", "high");
      break;
    default:
      c.header("x-tier-class", "base");
  }
});
app.get("/s/ok", (c) => c.json({ plan: c.get("plan") }));
export default app;
"#;
    let out = compile_source(ok_src, "switch_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for pre/post switch:\n{}",
        out.code
    );
    assert!(
        out.code.contains("switch ("),
        "expected emitted switch statement:\n{}",
        out.code
    );

    // Soundness fallbacks: await next() inside switch, labeled break, var inside switch
    for (name, src_bad) in [
        (
            "await_next_in_switch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/a/*", async (c, next) => {
  switch (c.req.header("x-k")) {
    case "1":
      await next();
      break;
  }
});
app.get("/a/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "labeled_break_in_switch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/b/*", async (c, next) => {
  switch (c.req.header("x-k")) {
    case "1":
      break outer;
  }
  await next();
});
app.get("/b/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "var_in_post_switch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/c/*", async (c, next) => {
  await next();
  switch (c.req.header("x-k")) {
    case "1":
      var x = "1";
      c.header("x-v", x);
      break;
  }
});
app.get("/c/1", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_post_next_c_res_replacement_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/a/*", async (c, next) => {
  await next();
  const txt = await c.res.text();
  c.res = new Response("wrapped:" + txt, { status: 201, headers: { "content-type": "text/plain" } });
});
app.use("/b/*", async (c, next) => {
  await next();
  c.res = undefined as any;
  c.res = new Response("clean", { status: 202 });
});
app.get("/a/1", (c) => c.text("ok"));
app.get("/b/1", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src_ok, "post_cres_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for post-next c.res replacement:\n{}",
        out.code
    );
    assert!(
        out.code.contains("function __pyris_set_res("),
        "expected __pyris_set_res helper in output:\n{}",
        out.code
    );

    // Soundness fallbacks: pre-next c.res assignment & c.res = c.text(...) must fall back
    for (name, src_bad) in [
        (
            "pre_next_c_res_assign",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/x/*", async (c, next) => {
  c.res = new Response("early");
  await next();
});
app.get("/x/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "post_next_c_res_ctx_helper_rhs",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/y/*", async (c, next) => {
  await next();
  c.res = c.text("override", 418);
});
app.get("/y/1", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_pre_and_post_loop_fusion_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { role: string } }>();
app.use("/a/*", async (c, next) => {
  let role = "guest";
  for (const part of (c.req.header("x-r") ?? "").split(",")) {
    if (!part) continue;
    if (part === "bad") return c.text("no", 403);
    if (part === "admin") { role = "admin"; break; }
  }
  c.set("role", role);
  await next();
  for (let i = 0; i < 2; i++) {
    c.header(`x-i-${i}`, role);
  }
});
app.get("/a/1", (c) => c.text(c.get("role")));
export default app;
"#;
    let out = compile_source(src_ok, "loop_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for pre/post loop middleware:\n{}",
        out.code
    );

    for (name, src_bad) in [
        (
            "await_next_in_loop",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/n/*", async (c, next) => {
  for (let i = 0; i < 1; i++) {
    await next();
  }
});
app.get("/n/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "labeled_break_in_loop",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/l/*", async (c, next) => {
  outer: for (let i = 0; i < 2; i++) {
    break outer;
  }
  await next();
});
app.get("/l/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "var_in_for_init",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/v/*", async (c, next) => {
  for (var i = 0; i < 2; i++) {
    c.header("x-i", String(i));
  }
  await next();
});
app.get("/v/1", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "for_await_loop",
            r#"
import { Hono } from "hono";
async function* gen() { yield "a"; }
const app = new Hono();
app.use("/fa/*", async (c, next) => {
  for await (const x of gen()) {
    c.header("x-x", x);
  }
  await next();
});
app.get("/fa/1", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_destructuring_bindings_fusion_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { val: string } }>();
app.use("/d/*", async (c, next) => {
  const keyName = "pathname";
  const { [keyName]: p, search = "" } = new URL(c.req.url);
  const { a, b = a + 1 } = { a: 2 };
  let [first, , third = "z", ...rest] = (c.req.header("x-list") ?? "").split(",");
  let acc = `${p}|${search}|${a}|${b}|${first}|${third}|${rest.length}`;
  for (const [k, v] of c.req.raw.headers.entries()) {
    if (k === "x-flag") acc += v;
  }
  c.set("val", acc);
  await next();
  const { status, ok } = c.res;
  c.header("x-out", `${p}:${status}:${ok}`);
});
app.get("/d/ok", (c) => c.text(c.get("val")));
export default app;
"#;
    let out = compile_source(src_ok, "destruct_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for destructuring custom middleware:\n{}",
        out.code
    );
    assert!(!out.code.contains("__PyrisContext"));

    for (name, src_bad) in [
        (
            "var_destructuring",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  var { pathname } = new URL(c.req.url);
  c.header("x-p", pathname);
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "tdz_self_reference_in_default",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  const { a = a } = { a: undefined };
  c.header("x-a", String(a));
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "tdz_forward_reference_in_default",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  const { a = b, b = 1 } = {};
  c.header("x-a", `${a}:${b}`);
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "for_of_var_destructuring",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  for (var [k, v] of c.req.raw.headers.entries()) {
    if (k === "x-a") c.header("x-b", v);
  }
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_post_next_c_res_headers_mutators_and_soundness_fallbacks() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  const dyn = c.req.header("x-in");
  await next();
  c.res.headers.set("x-lit", "1");
  c.res.headers.set("x-dyn", dyn as any);
  c.res.headers.append("set-cookie", "a=1; Path=/");
  c.res.headers.delete("x-drop");
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "post_res_headers.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for post-next c.res.headers mutators:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_res_hdr(") && out.code.contains("String("),
        "expected __pyris_res_hdr with String(...) guard for dynamic set value:\n{}",
        out.code
    );

    for (name, src_bad) in [
        (
            "pre_next_res_headers_set",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  c.res.headers.set("x-pre", "1");
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "post_next_res_headers_set_arity_1",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  await next();
  (c.res.headers as any).set("x-only-key");
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "post_next_res_headers_delete_arity_2",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  await next();
  (c.res.headers as any).delete("x-a", "extra");
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "post_next_res_headers_spread_arg",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  const args: [string, string] = ["x-a", "1"];
  await next();
  c.res.headers.set(...args);
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "post_next_res_headers_subexpr",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/*", async (c, next) => {
  await next();
  const r = c.res.headers.set("x-a", "1");
  c.header("x-r", String(r));
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn c_var_destructuring_and_bracket_access_with_soundness_fallbacks() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { user: string; "x-tenant": string } }>();
app.use("/*", async (c, next) => {
  c.set("user", "alice");
  c.set("x-tenant", "acme");
  await next();
});
app.use("/*", async (c, next) => {
  const { user, "x-tenant": t } = c.var;
  if (user === "bad") return c.text(t, 403);
  await next();
  const { user: pu } = c.var;
  c.header("x-u", `${pu}:${c.var["x-tenant"]}`);
});
app.get("/a", (c) => {
  const { user, "x-tenant": tenant } = c.var;
  return c.json({ user, tenant, b: c.var["x-tenant"] });
});
export default app;
"#;
    let out = compile_source(src, "c_var_destruct.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for c.var destructuring & bracket access:\n{}",
        out.code
    );

    for (name, src_bad) in [
        (
            "c_var_rest_spread",
            r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { user: string } }>();
app.use("/*", async (c, next) => { c.set("user", "a"); await next(); });
app.get("/a", (c) => { const { user, ...rest } = c.var; return c.json({ user, rest }); });
export default app;
"#,
        ),
        (
            "c_var_bare_escape",
            r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { user: string } }>();
app.use("/*", async (c, next) => { c.set("user", "a"); await next(); });
app.get("/a", (c) => { const all = c.var; return c.json(all); });
export default app;
"#,
        ),
        (
            "c_var_computed_destruct_key",
            r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { user: string } }>();
app.use("/*", async (c, next) => { c.set("user", "a"); await next(); });
app.get("/a", (c) => { const k = "user"; const { [k]: u } = c.var; return c.json({ u }); });
export default app;
"#,
        ),
        (
            "c_var_dynamic_bracket",
            r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { user: string } }>();
app.use("/*", async (c, next) => { c.set("user", "a"); await next(); });
app.get("/a", (c) => { const k = "user" as const; return c.json({ u: c.var[k] }); });
export default app;
"#,
        ),
        (
            "c_var_unset_key_in_handler",
            r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { user: string; missing?: string } }>();
app.use("/*", async (c, next) => { c.set("user", "a"); await next(); });
app.get("/a", (c) => { const { user, missing } = c.var; return c.json({ user, missing }); });
export default app;
"#,
        ),
        (
            "c_var_var_decl",
            r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { user: string } }>();
app.use("/*", async (c, next) => { c.set("user", "a"); await next(); });
app.get("/a", (c) => { var { user } = c.var; return c.json({ user }); });
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn web_response_redirect_error_and_preamble_fusion_with_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { u: string } }>();
app.use("/u/*", async (c, next) => {
  const u = c.req.header("x-u");
  if (!u) return Response.redirect("https://example.com/login", 302);
  c.set("u", u);
  await next();
});
app.get("/r1", () => Response.redirect("https://example.com/a"));
app.get("/r2/:id", (c) => {
  const id = c.req.param("id");
  return Response.redirect(`https://example.com/items/${id}`, 307);
});
app.get("/u/home", (c) => Response.redirect(`https://example.com/${c.get("u")}`, 308));
app.get("/err", () => Response.error());
app.get("/pj/:id", (c) => { const id = c.req.param("id"); return Response.json({ id }, { status: 201 }); });
app.get("/pn/:id", (c) => { const id = c.req.param("id"); return new Response(id, { status: 202 }); });
app.notFound(() => Response.redirect("https://example.com/404", 302));
export default app;
"#;
    let out_ok = compile_source(src_ok, "web_resp_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion:\n{}",
        out_ok.code
    );
    assert!(out_ok.code.contains("Response.redirect("));
    assert!(out_ok.code.contains("Response.error()"));
    assert!(!out_ok.code.contains("__PyrisContext"));

    for (name, src_bad) in [
        (
            "redirect_with_c_header",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => { c.header("x-a", "1"); return Response.redirect("https://example.com/a", 302); });
export default app;
"#,
        ),
        (
            "redirect_with_c_status",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => { c.status(201); return Response.redirect("https://example.com/a", 302); });
export default app;
"#,
        ),
        (
            "redirect_with_spread",
            r#"
import { Hono } from "hono";
const app = new Hono();
const args: [string, number] = ["https://example.com/a", 301];
app.get("/a", () => Response.redirect(...args));
export default app;
"#,
        ),
        (
            "redirect_with_header_mw",
            r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", poweredBy());
app.get("/a", () => Response.redirect("https://example.com/a", 301));
export default app;
"#,
        ),
        (
            "not_found_redirect_with_header_mw",
            r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", poweredBy());
app.get("/a", (c) => c.text("ok"));
app.notFound(() => Response.redirect("https://example.com/404", 302));
export default app;
"#,
        ),
        (
            "error_with_extra_arg",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", () => (Response as any).error(1));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn route_handler_returning_loops_fusion_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { role: string } }>();
app.use("/loop/*", poweredBy());
app.use("/loop/*", async (c, next) => {
  c.set("role", c.req.header("x-role") ?? "guest");
  await next();
});
app.post("/loop/for-of", async (c) => {
  const items = await c.req.json();
  let sum = 0;
  for (const x of items) {
    if (x.skip) continue;
    if (x.stop) break;
    if (x.val < 0) return c.json({ bad: x.name }, 400);
    sum += x.val;
  }
  return c.json({ sum, role: c.var.role });
});
app.get("/loop/for/:t", (c) => {
  const t = c.req.param("t");
  const arr = ["a", "b"];
  for (let i = 0; i < arr.length; i++) {
    if (arr[i] === t) {
      c.header("x-hit", String(i));
      return c.json({ i });
    }
  }
  return c.text("miss", 404);
});
app.post("/loop/for-in", async (c) => {
  const obj = await c.req.json();
  for (const k in obj) {
    if (k === "bad") return c.text("no", 403);
  }
  return c.text("ok");
});
app.get("/loop/while-do/:n", (c) => {
  const n = Number(c.req.param("n"));
  let i = 0;
  while (i < n) {
    if (i === 2) return c.text("two");
    i++;
  }
  let j = 0;
  do {
    if (j === 1 && n === 1) return c.json({ one: true });
    j++;
  } while (j < n);
  return c.text("end");
});
app.post("/loop/direct-throw", async (c) => {
  const xs = await c.req.json();
  for (const x of xs) {
    if (x.boom) throw new HTTPException(418, { message: "teapot" });
    if (!x.ok) continue;
    return c.json({ id: x.id });
  }
  return c.text("none", 404);
});
export default app;
"#;
    let out = compile_source(src_ok, "loop_ret_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for route-handler returning loops:\n{}",
        out.code
    );
    assert!(!out.code.contains("__PyrisContext"));
    assert!(out.code.contains("for (const x of items)"));
    assert!(out.code.contains("for (let i = 0; i < arr.length; i++)"));
    assert!(out.code.contains("for (const k in obj)"));
    assert!(out.code.contains("while (i < n)"));
    assert!(out.code.contains("} while (j < n);"));

    for (name, src_bad) in [
        (
            "for_await_loop",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", async (c) => {
  const iter = { async *[Symbol.asyncIterator]() { yield "x"; } };
  for await (const x of iter) {
    return c.text(x);
  }
  return c.text("none");
});
export default app;
"#,
        ),
        (
            "var_in_returning_loop_header",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  for (var i = 0; i < 3; i++) {
    if (i === 1) return c.text("one");
  }
  return c.text("done");
});
export default app;
"#,
        ),
        (
            "loop_body_c_header_mutation",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  for (const x of ["a", "b"]) {
    c.header("x-seen", x);
    if (x === "b") return c.text("b");
  }
  return c.text("done");
});
export default app;
"#,
        ),
        (
            "loop_shadowing_c",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  for (const c of [1, 2]) {
    if (c === 2) return new Response(String(c));
  }
  return c.text("done");
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn non_terminal_switch_early_return_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
const app = new Hono();
app.get("/sw/:k", (c) => {
  const k = c.req.param("k");
  let tag = "none";
  switch (k) {
    case "err":
      c.header("x-hit", "err");
      return c.text("bad", 400);
    case "boom":
      throw new HTTPException(418, { message: "teapot" });
    case "a":
    case "b":
      tag = "ab";
      break;
    case "scoped": {
      const msg = c.req.query("m") ?? "ok";
      if (msg === "no") return c.text("no", 403);
      tag = msg;
      break;
    }
    default:
      tag = "other";
      break;
  }
  return c.json({ k, tag });
});
export default app;
"#;
    let out_ok = compile_source(src_ok, "sw_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "non-terminal switch with early return/throw should stay Zero-Context:\n{}",
        out_ok.code
    );
    assert!(
        out_ok.code.contains("switch ("),
        "compiled output should preserve switch statement:\n{}",
        out_ok.code
    );

    for (name, src_bad) in [
        (
            "var_in_returning_switch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a/:k", (c) => {
  switch (c.req.param("k")) {
    case "x":
      var leaked = 1;
      break;
    case "y":
      return c.text("y");
  }
  return c.text(String(leaked));
});
export default app;
"#,
        ),
        (
            "fallthrough_c_header_mutation_in_switch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a/:k", (c) => {
  switch (c.req.param("k")) {
    case "x":
      c.header("x-leaked", "1");
      break;
    case "y":
      return c.text("y");
  }
  return c.text("done");
});
export default app;
"#,
        ),
        (
            "switch_case_shadowing_c",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a/:k", (c) => {
  switch (c.req.param("k")) {
    case "x": {
      const c = "shadow";
      if (c === "shadow") return new Response(c);
      break;
    }
  }
  return c.text("done");
});
export default app;
"#,
        ),
        (
            "continue_in_top_level_switch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a/:k", (c) => {
  switch (c.req.param("k")) {
    case "x":
      return c.text("x");
    case "y":
      continue;
  }
  return c.text("done");
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn non_terminal_if_else_early_return_zero_context_and_soundness_fallbacks() {
    let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", poweredBy());
app.get("/a", (c) => {
  let msg = "init";
  const q = c.req.query("q");
  if (q === "bad") {
    c.header("x-err", "1");
    return c.text("bad", 400);
  } else {
    msg = "ok:" + (q ?? "none");
  }
  return c.text(msg);
});
app.get("/b", (c) => {
  let sum = 0;
  for (const x of (c.req.query("xs") ?? "").split(",")) {
    if (x === "stop") {
      return c.text("stop:" + sum, 202);
    } else {
      sum += Number(x) || 0;
    }
  }
  return c.text("sum:" + sum);
});
export default app;
"#;
    let out = compile_source(src, "if_branch.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context elimination for non-terminal if/else with early return:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("__PyrisContext"),
        "expected no __PyrisContext in generated output:\n{}",
        out.code
    );

    // Soundness fallbacks: var declaration, fallthrough c.header mutation, c shadowing, top-level break.
    for (name, src_bad) in [
        (
            "var_in_if_else_branch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  if (c.req.query("q") === "1") {
    return c.text("one");
  } else {
    var leaked = "yes";
  }
  return c.text(leaked);
});
export default app;
"#,
        ),
        (
            "fallthrough_c_header_in_if_else",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  if (c.req.query("q") === "1") {
    return c.text("one");
  } else {
    c.header("x-leaked", "1");
  }
  return c.text("done");
});
export default app;
"#,
        ),
        (
            "c_shadowing_in_if_else",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  if (c.req.query("q") === "1") {
    return c.text("one");
  } else {
    const c = "shadow";
    if (c === "shadow") return new Response(c);
  }
  return c.text("done");
});
export default app;
"#,
        ),
        (
            "break_in_top_level_if_else",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  if (c.req.query("q") === "1") {
    return c.text("one");
  } else {
    break;
  }
  return c.text("done");
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn try_catch_finally_early_return_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", poweredBy());
app.get("/a", (c) => {
  let cleaned = false;
  try {
    const q = c.req.query("q") ?? "";
    if (!q) return c.json({ ok: false }, 400);
    return c.json({ ok: true, v: JSON.parse(q) });
  } catch (e) {
    return c.json({ ok: false, err: String(e) }, 422);
  } finally {
    cleaned = true;
  }
});
app.get("/b", (c) => {
  let log = "";
  try {
    if (c.req.query("fast")) return c.text("fast");
    log = "norm";
  } finally {
    log += ":fin";
  }
  return c.text(log);
});
app.get("/c", (c) => {
  try {
    if (c.req.query("bad")) throw new HTTPException(403, { message: "no" });
    return c.text("ok");
  } catch (e) {
    if (e instanceof HTTPException) return c.text("caught:" + e.status, 418);
    return c.text("other", 500);
  } finally {
    void 0;
  }
});
export default app;
"#;
    let out = compile_source(src_ok, "try_finally_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for try/catch/finally:\n{}",
        out.code
    );
    assert!(!out.code.contains("__PyrisContext"));

    for (name, src_bad) in [
        (
            "c_header_in_try_with_catch",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  try {
    c.header("x-a", "1");
    const v = JSON.parse(c.req.query("q") ?? "");
    return c.json(v);
  } catch {
    return c.text("err", 500);
  } finally {
    void 0;
  }
});
export default app;
"#,
        ),
        (
            "c_header_in_finally",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  try {
    return c.text("ok");
  } finally {
    c.header("x-fin", "1");
  }
});
export default app;
"#,
        ),
        (
            "catch_c_shadowing",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  try {
    JSON.parse(c.req.query("q") ?? "");
    return c.text("ok");
  } catch (c) {
    return new Response(String(c));
  } finally {
    void 0;
  }
});
export default app;
"#,
        ),
        (
            "catch_destructuring",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  try {
    JSON.parse(c.req.query("q") ?? "");
    return c.text("ok");
  } catch ({ message }: any) {
    return c.text(String(message), 400);
  } finally {
    void 0;
  }
});
export default app;
"#,
        ),
        (
            "var_in_try_finally",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  try {
    var x = 1;
    return c.text(String(x));
  } finally {
    void 0;
  }
});
export default app;
"#,
        ),
        (
            "non_terminating_terminal_try",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  try {
    if (c.req.query("q")) return c.text("ok");
  } finally {
    void 0;
  }
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn multi_step_on_error_throw_fusion_and_soundness_fallbacks() {
    // 1. Multi-step arrow onError with custom error param `e`, helper calls inside steps,
    //    and TDZ-safe `catch (err) { throw err; }` under poweredBy() + pre-next c.header().
    let src_arrow = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.use("/api/*", async (c, next) => {
  c.header("x-api", "v1");
  await next();
});
app.onError((e, c) => {
  if (e instanceof HTTPException) {
    return c.json({ error: e.message, status: e.status }, e.status);
  }
  const fmt = c.req.query("fmt") ?? "text";
  if (fmt === "json") {
    return c.json({ error: e.message }, 500);
  }
  return c.text(e.message, 500);
});
app.get("/api/rethrow", () => {
  try {
    throw new HTTPException(418, { message: "teapot" });
  } catch (err) {
    throw err;
  }
});
export default app;
"#;
    let out = compile_source(src_arrow, "c59_arrow.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context for multi-step onError:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("const err = err"),
        "must not emit TDZ `const err = err`:\n{}",
        out.code
    );
    assert!(
        out.code.contains("function __pyris_jstr(")
            && out.code.contains("function __pyris_jkv(")
            && out.code.contains("function __pyris_query("),
        "must emit helpers used inside onError steps:\n{}",
        out.code
    );

    // 2. Non-arrow function expression onError
    let src_fn = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.onError(function(error, c) {
  if (error instanceof HTTPException) {
    return c.text(error.message, error.status);
  }
  return c.text("internal", 500);
});
app.get("/a", () => {
  throw new HTTPException(401, { message: "unauth" });
});
export default app;
"#;
    let out_fn = compile_source(src_fn, "c59_fn.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_fn.report.context_eliminated,
        "expected Zero-Context for function expression onError:\n{}",
        out_fn.code
    );

    // 3. Soundness fallbacks
    for (name, src_bad) in [
        (
            "async_on_error",
            r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", poweredBy());
app.onError(async (e, c) => c.text(e.message, 500));
app.get("/a", () => { throw new Error("x"); });
export default app;
"#,
        ),
        (
            "destructured_err_param",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.onError(({ message }, c) => c.text(message, 500));
app.get("/a", () => { throw new Error("x"); });
export default app;
"#,
        ),
        (
            "rethrow_inside_on_error",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.onError((err, c) => { throw err; });
app.get("/a", () => { throw new Error("x"); });
export default app;
"#,
        ),
        (
            "reserved_err_param_name",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.onError((request, c) => c.text(request.message, 500));
app.get("/a", () => { throw new Error("x"); });
export default app;
"#,
        ),
        (
            "function_expr_this_on_error",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.onError(function(err, c) { return c.text(String(this), 500); });
app.get("/a", () => { throw new Error("x"); });
export default app;
"#,
        ),
        (
            "dynamic_header_mw_with_throw",
            r#"
import { Hono } from "hono";
import { requestId } from "hono/request-id";
const app = new Hono();
app.use("*", requestId());
app.onError((e, c) => c.text(e.message, 500));
app.get("/a", () => { throw new Error("x"); });
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn block_scope_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  let x = "init";
  {}
  {
    const tmp = c.req.query("q") ?? "";
    if (tmp === "early") return c.text("early");
    x = tmp;
  }
  return c.json({ x });
});
app.get("/term", (c) => {
  {
    const v = c.req.query("v") ?? "d";
    return c.text(v);
  }
});
export default app;
"#;
    let out_ok = compile_source(src_ok, "block_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for block scopes:\n{}",
        out_ok.code
    );

    for (name, src_bad) in [
        (
            "var_inside_block",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  { var leaked = 1; }
  return c.text(String(leaked));
});
export default app;
"#,
        ),
        (
            "c_shadow_inside_block",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  { const c = "shadow"; if (c) return new Response(c); }
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "non_terminating_terminal_block",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  {
    if (c.req.query("x")) return c.text("x");
  }
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn labeled_statement_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/loop", (c) => {
  let acc = 0;
  outer: for (let i = 0; i < 3; i++) {
    for (let j = 0; j < 3; j++) {
      if (j === 1) continue outer;
      if (i === 2) return c.json({ acc });
      acc++;
    }
  }
  return c.json({ acc });
});
app.get("/blk", (c) => {
  let x = "a";
  done: {
    if (c.req.query("skip")) break done;
    if (c.req.query("early")) return c.text("early");
    x = "b";
  }
  return c.text(x);
});
export default app;
"#;
    let out_ok = compile_source(src_ok, "labeled_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for labeled statements:\n{}",
        out_ok.code
    );

    for (name, src_bad) in [
        (
            "var_inside_labeled_block",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  lbl: { var leaked = 1; break lbl; }
  return c.text(String(leaked));
});
export default app;
"#,
        ),
        (
            "c_header_undefined_delete_inside_labeled_block",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  lbl: { c.header("x-a", undefined); break lbl; }
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "terminal_labeled_block_with_break",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  lbl: {
    if (c.req.query("skip")) break lbl;
    return c.text("ok");
  }
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn non_terminal_control_flow_ctx_mutations_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/sw/:m", (c) => {
  switch (c.req.param("m")) {
    case "a":
    case "b":
      c.header("X-M", "ab");
      c.status(201);
      c.set("k", "ab");
      break;
    case "c": {
      const v = c.req.query("v") ?? "c";
      c.header("X-M", v);
      c.status(202);
      break;
    }
    default:
      c.header("X-M", "d");
      break;
  }
  return c.json({ k: c.get("k") });
});
app.get("/blk", (c) => {
  {
    const x = c.req.query("x") ?? "1";
    c.header("X-Blk", x);
    c.status(201);
    c.set("b", x);
  }
  return c.json({ b: c.get("b") });
});
app.get("/tr", (c) => {
  let v = null;
  try {
    v = JSON.parse(c.req.query("q") ?? "");
    c.header("X-Ok", "1");
    c.status(201);
  } catch {
    c.header("X-Ok", "0");
    c.status(206);
  } finally {
    c.header("X-Fin", "1");
  }
  return c.json({ v });
});
export default app;
"#;
    let out_ok = compile_source(src_ok, "nonterm_ctx_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for non-terminal switch/block/try ctx mutations:\n{}",
        out_ok.code
    );

    for (name, src_bad) in [
        (
            "switch_non_empty_fallthrough_with_header",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a/:m", (c) => {
  switch (c.req.param("m")) {
    case "a":
      c.header("X-A", "1");
    case "b":
      c.header("X-B", "2");
      break;
  }
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "try_ctx_mutation_before_throwable_stmt",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  try {
    c.header("X-Before", "1");
    JSON.parse(c.req.query("q") ?? "");
  } catch {
    c.status(206);
  }
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "try_append_then_catch_set_same_header",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  try {
    c.header("X-Tag", "a", { append: true });
  } catch {
    c.header("X-Tag", "b");
  }
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "block_header_delete_undefined",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  {
    c.header("X-Del", undefined);
  }
  return c.text("ok");
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_middleware_set_delete_cookie_zero_context_and_soundness_fallbacks() {
    let ok_src = r#"
import { Hono } from "hono";
import { setCookie, deleteCookie, getCookie } from "hono/cookie";
const app = new Hono();
app.use("/p/*", async (c, next) => {
  setCookie(c, "a", "1", { httpOnly: true });
  setCookie(c, "b", c.req.header("x-b") ?? "2");
  deleteCookie(c, "old");
  await next();
});
app.use("/q/*", async (c, next) => {
  const sid = getCookie(c, "sid");
  await next();
  if (!sid) {
    setCookie(c, "sid", "new", { sameSite: "Lax" });
  } else {
    deleteCookie(c, "sid", { path: "/" });
  }
});
app.get("/p/x", (c) => c.text("p"));
app.get("/q/x", (c) => c.text("q"));
export default app;
"#;
    let out = compile_source(ok_src, "mw_cookie_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "custom pre/post middleware setCookie/deleteCookie must compile Zero-Context:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/cookie"),
        "unused hono/cookie import should be pruned:\n{}",
        out.code
    );

    for (name, src_bad) in [
        (
            "pre_mw_dynamic_cookie_name",
            r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.use("*", async (c, next) => {
  const n = c.req.header("x-name") ?? "k";
  setCookie(c, n, "v");
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "post_mw_dynamic_cookie_opts",
            r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.use("*", async (c, next) => {
  await next();
  setCookie(c, "k", "v", { expires: new Date() });
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
    // Cycle 86: setCookie() before early guard now fuses cleanly into Zero-Context AOT.
    let out_guard_cookie = compile_source(
        r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.use("*", async (c, next) => {
  setCookie(c, "pre", "1");
  if (c.req.header("x-stop")) return c.text("stop", 401);
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        "pre_mw_cookie_before_early_guard.ts",
        &CompileOptions::default(),
    )
    .expect("compile_source should succeed");
    assert!(
        out_guard_cookie.report.context_eliminated,
        "pre_mw_cookie_before_early_guard should fuse Zero-Context:\n{}",
        out_guard_cookie.code
    );
    assert!(out_guard_cookie.code.contains("set-cookie"));
}

#[test]
fn custom_pre_next_conditional_header_and_cookie_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { setCookie, deleteCookie } from "hono/cookie";

const app = new Hono();
app.use("*", poweredBy());

app.use("/if/*", async (c, next) => {
  c.header("x-mode", "default");
  if (c.req.header("x-debug") === "1") {
    c.header("x-mode", "debug");
    c.header("x-trace", c.req.header("x-id") ?? "none");
    setCookie(c, "dbg", "on", { httpOnly: true, path: "/" });
  } else if (c.req.header("x-clear") === "1") {
    deleteCookie(c, "dbg", { path: "/" });
  }
  await next();
});
app.get("/if/ok", (c) => {
  setCookie(c, "route_c", "r1");
  return c.text("ok");
});

app.use("/sw/*", async (c, next) => {
  switch (c.req.header("x-tier")) {
    case "pro":
      c.header("x-tier-out", "pro");
      break;
    default:
      c.header("x-tier-out", "free");
      break;
  }
  await next();
});
app.get("/sw/ok", (c) => c.text("sw"));

app.use("/try/*", async (c, next) => {
  try {
    const parsed = JSON.parse(c.req.header("x-json") ?? "{}");
    c.header("x-parsed", String(parsed.k ?? "none"));
  } catch {
    c.header("x-parsed", "err");
  }
  await next();
});
app.get("/try/ok", (c) => c.text("try"));

app.use("/loop/*", async (c, next) => {
  const items = ["a", "b", "c"];
  for (const item of items) {
    c.header("x-last", item);
  }
  await next();
});
app.get("/loop/ok", (c) => c.text("loop"));

export default app;
"#;
    let out = compile_source(src_ok, "pre_cond_hdr_cookie.ts", &CompileOptions::default())
        .expect("pre-next conditional c.header/setCookie/deleteCookie should fuse Zero-Context");
    assert!(
        out.report.context_eliminated,
        "expected context_eliminated:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("__PyrisContext"),
        "expected no __PyrisContext:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/cookie"),
        "expected hono/cookie import pruned:\n{}",
        out.code
    );

    for (name, src_bad) in [
        (
            "pre_loop_set_cookie_fallback",
            r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.use("*", async (c, next) => {
  for (const v of ["a", "b"]) {
    setCookie(c, "k", v);
  }
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "pre_cond_content_type_fallback",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  if (c.req.header("x-ct") === "1") {
    c.header("content-type", "text/custom");
  }
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "pre_cond_undefined_delete_fallback",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  if (c.req.header("x-del") === "1") {
    c.header("x-a", undefined);
  }
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn route_loop_and_labeled_ctx_mutations_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { setCookie, deleteCookie } from "hono/cookie";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());

app.get("/loop-all", (c) => {
  c.header("X-Last", "init");
  const tags = (c.req.query("tags") ?? "a,b").split(",");
  for (const t of tags) {
    if (t === "skip") continue;
    c.header("X-Tag", t, { append: true });
    c.header("X-Last", t);
    setCookie(c, "c_tag", t, { path: "/" });
    if (t === "err") c.status(202);
    c.set("lastTag", t);
  }
  if (c.req.query("del") === "1") {
    deleteCookie(c, "old", { path: "/" });
  }
  return c.json({ last: c.get("lastTag") ?? null });
});

app.get("/while-do", (c) => {
  let i = 0;
  while (i < 2) {
    c.header("X-W", String(i), { append: true });
    i++;
  }
  do {
    c.header("X-D", String(i));
    i++;
  } while (i < 3);
  return c.text("ok");
});

app.get("/labeled-blk", (c) => {
  c.header("X-Blk", "0");
  blk: {
    c.header("X-Blk", "1");
    if (c.req.query("stop") === "1") break blk;
    c.header("X-Blk", "2");
    c.status(201);
  }
  return c.text("blk");
});

app.get("/labeled-loop", (c) => {
  outer: for (let i = 0; i < 3; i++) {
    for (let j = 0; j < 2; j++) {
      c.header("X-Pair", `${i}-${j}`, { append: true });
      if (i === 1 && j === 0) break outer;
    }
  }
  return c.text("pairs");
});

export default app;
"#;
    let out = compile_source(
        src_ok,
        "route_loop_labeled_ctx.ts",
        &CompileOptions::default(),
    )
    .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected 100% Zero-Context for route loop & labeled ctx mutations:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/cookie"),
        "hono/cookie import should be pruned:\n{}",
        out.code
    );

    // Soundness fallbacks
    for (name, src_bad) in [
        (
            "loop_header_content_type_fallback",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  for (let i = 0; i < 2; i++) {
    c.header("content-type", "text/custom");
  }
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "loop_header_undefined_delete_fallback",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  for (let i = 0; i < 2; i++) {
    c.header("x-a", undefined);
  }
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "loop_header_append_and_overwrite_same_key_fallback",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  for (let i = 0; i < 2; i++) {
    c.header("x-a", String(i), { append: true });
    c.header("x-a", "final");
  }
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "loop_set_read_same_key_inside_loop_fallback",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  c.set("k", "init");
  for (let i = 0; i < 2; i++) {
    const prev = c.get("k");
    c.set("k", prev + i);
  }
  return c.text(String(c.get("k")));
});
export default app;
"#,
        ),
        (
            "loop_dynamic_header_key_fallback",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => {
  for (const k of ["x-a", "x-b"]) {
    c.header(k, "1");
  }
  return c.text("ok");
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn route_index_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { routePath, baseRoutePath, basePath } from "hono/route";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { preIdx: number } }>();
app.use("*", poweredBy());
app.use("*", async (c, next) => {
  c.set("preIdx", c.req.routeIndex);
  c.header("x-pre-idx", String(c.req.routeIndex));
  await next();
  c.header("x-post-idx", String(c.req.routeIndex));
});
app.get("/items/:id", (c) => {
  return c.json({
    idx: c.req.routeIndex,
    pre: c.get("preIdx"),
    rp: routePath(c, c.req.routeIndex),
    brp: baseRoutePath(c, c.req.routeIndex),
    bp: basePath(c, c.req.routeIndex),
  });
});
app.get("/miss", (c) => c.notFound());
app.notFound((c) => c.json({ nfIdx: c.req.routeIndex }, 404));
export default app;
"#;
    let out = compile_source(src_ok, "route_index_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for c.req.routeIndex:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("__PYRIS_MW_ROUTE_IDX__"),
        "placeholder must never leak into generated JS:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/route"),
        "hono/route import should be pruned when folded:\n{}",
        out.code
    );

    // 0-middleware app.notFound with c.req.routeIndex also fuses Zero-Context (index 0).
    let src_zero_mw = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/a", (c) => c.json({ idx: c.req.routeIndex }));
app.notFound((c) => c.json({ nfIdx: c.req.routeIndex }, 404));
export default app;
"#;
    let out_zero = compile_source(src_zero_mw, "route_index_zero_mw.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_zero.report.context_eliminated,
        "expected Zero-Context for 0-mw routeIndex + notFound:\n{}",
        out_zero.code
    );
    assert!(!out_zero.code.contains("__PYRIS_MW_ROUTE_IDX__"));

    // Soundness fallback: combine except() alters registered matchedRoutes slot count.
    let src_combine = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", except("/skip", poweredBy()));
app.get("/a", (c) => c.json({ idx: c.req.routeIndex }));
export default app;
"#;
    let out_combine = compile_source(src_combine, "route_index_combine.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_combine.report.context_eliminated,
        "expected safe fallback when combine except() is paired with c.req.routeIndex:\n{}",
        out_combine.code
    );
    assert!(
        out_combine.code.contains("this.routeIndex = 0;"),
        "fallback __PyrisRequest should initialize routeIndex:\n{}",
        out_combine.code
    );
}

#[test]
fn signed_cookie_middleware_and_loop_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { setSignedCookie, getSignedCookie } from "hono/cookie";
import { poweredBy } from "hono/powered-by";

const SECRET = "s3cr3t";
const app = new Hono<{ Variables: { sid: string } }>();
app.use("*", poweredBy());
app.use("/mw/*", async (c, next) => {
  const sid = (await getSignedCookie(c, SECRET, "sid")) || "anon";
  c.set("sid", sid);
  await setSignedCookie(c, "pre_s", sid, SECRET, { httpOnly: true, path: "/" });
  if (c.req.header("x-opt") === "1") {
    await setSignedCookie(c, "cond_s", "1", SECRET, { sameSite: "Lax", path: "/" });
  }
  await next();
  await setSignedCookie(c, "post_s", "done", SECRET, { path: "/" });
});
app.get("/mw/a", (c) => c.json({ sid: c.get("sid") }));
app.get("/loop", async (c) => {
  for (const x of ["a", "b"]) {
    await setSignedCookie(c, "item_s", x, SECRET, { path: "/" });
  }
  return c.text("ok");
});
export default app;
"#;
    let out = compile_source(src_ok, "signed_cookie_mw_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for setSignedCookie in middlewares & route loops:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/cookie"),
        "hono/cookie import should be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_sign_cookie(") && out.code.contains("__pyris_get_signed_cookie("),
        "signed cookie helpers must be emitted:\n{}",
        out.code
    );

    for (name, src_bad) in [
        (
            "pre_mw_signed_cookie_dynamic_name",
            r#"
import { Hono } from "hono";
import { setSignedCookie } from "hono/cookie";
const app = new Hono();
app.use("*", async (c, next) => {
  const k = c.req.header("x-k") ?? "k";
  await setSignedCookie(c, k, "v", "sec");
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "pre_mw_signed_cookie_in_loop",
            r#"
import { Hono } from "hono";
import { setSignedCookie } from "hono/cookie";
const app = new Hono();
app.use("*", async (c, next) => {
  for (const v of ["a", "b"]) {
    await setSignedCookie(c, "k", v, "sec");
  }
  await next();
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "post_mw_signed_cookie_dynamic_opts",
            r#"
import { Hono } from "hono";
import { setSignedCookie } from "hono/cookie";
const app = new Hono();
app.use("*", async (c, next) => {
  await next();
  await setSignedCookie(c, "k", "v", "sec", { expires: new Date() });
});
app.get("/a", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "route_loop_signed_cookie_unawaited",
            r#"
import { Hono } from "hono";
import { setSignedCookie } from "hono/cookie";
const app = new Hono();
app.get("/a", async (c) => {
  for (const v of ["a", "b"]) {
    setSignedCookie(c, "k", v, "sec");
  }
  return c.text("ok");
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn c_finalized_zero_context_and_soundness_fallbacks() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
const app = new Hono();
app.use("*", async (c, next) => {
  const pre = c.finalized;
  if (c.req.header("x-block") === "1") {
    return c.json({ blocked: true, fin: c.finalized }, 401);
  }
  await next();
  if (c.finalized) {
    c.header("x-fin", `${pre}->${c.finalized}`);
  }
});
app.use(
  "/ok",
  except(
    (c) => c.finalized,
    async (c, next) => {
      await next();
      c.header("x-ex", String(c.finalized));
    },
  ),
);
app.get("/ok", (c) => c.json({ fin: c.finalized }));
app.notFound((c) => c.text(`nf:${c.finalized}`, 404));
export default app;
"#;
    let out = compile_source(src, "c_finalized_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for c.finalized:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("__PyrisContext"),
        "expected no __PyrisContext:\n{}",
        out.code
    );

    for (name, src_bad) in [
        (
            "on_error_reads_c_finalized",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.onError((err, c) => c.text(`err:${c.finalized}:${err.message}`, 500));
app.get("/boom", (c) => {
  if (c.req.query("x")) throw new Error("boom");
  return c.text("ok");
});
export default app;
"#,
        ),
        (
            "try_wrap_next_catch_reads_c_finalized",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  try {
    await next();
  } catch (err) {
    c.header("x-err-fin", String(c.finalized));
    throw err;
  }
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "route_mutates_c_finalized",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/mut", (c) => {
  (c as any).finalized = true;
  return c.text("ok");
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn c_error_zero_context_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
const app = new Hono();
app.use("/ok", async (c, next) => {
  c.header("x-pre-err", String(c.error));
  await next();
});
app.use(
  "/ex/*",
  except(
    (c) => c.error !== undefined,
    async (c, next) => {
      await next();
      c.header("x-ex", "1");
    },
  ),
);
app.onError((e, c) => c.text("oe:" + String(c.error === e) + ":" + (c.error?.message ?? ""), 500));
app.notFound((c) => c.text("nf:" + String(c.error), 404));
app.get("/ok", (c) => c.text("ok:" + String(c.error)));
app.get("/ex/hit", (c) => c.text("ex:" + String(c.error)));
app.get("/boom", (c) => {
  throw new Error("kaboom");
});
export default app;
"#;
    let out = compile_source(src_ok, "c_error_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for c.error across routes/pre-mw/except/onError/notFound:\n{}",
        out.code
    );
    assert!(!out.code.contains("__PyrisContext"));

    for (name, src_bad) in [
        (
            "post_next_reads_c_error",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  await next();
  if (c.error) {
    c.header("x-err", c.error.message);
  }
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "try_wrap_next_catch_reads_c_error",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("*", async (c, next) => {
  try {
    await next();
  } catch (err) {
    c.header("x-err", String(c.error));
    throw err;
  }
});
app.get("/ok", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "route_mutates_c_error",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/mut", (c) => {
  c.error = new Error("x");
  return c.text("ok");
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn custom_not_found_in_middleware_guards_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { disableSSG, onlySSG } from "hono/ssg";
const app = new Hono();
app.use("/secret/*", async (c, next) => {
  if (c.req.header("x-key") !== "ok") return c.notFound();
  await next();
});
app.get("/secret/data", (c) => c.text("ok"));
app.get("/no-ssg", disableSSG(), (c) => c.text("live"));
app.get("/only-ssg", onlySSG(), (c) => c.text("static"));
app.get("/route-nf", (c) => c.notFound());
app.notFound((c) => {
  c.header("x-nf-path", c.req.path);
  return c.json({ missing: c.req.path }, 404);
});
export default app;
"#;
    let out_ok = compile_source(src_ok, "custom_nf_mw_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context for custom app.notFound in mw guards & hono/ssg:\n{:?}\n{}",
        out_ok.report,
        out_ok.code
    );
    assert!(!out_ok.code.contains("__PyrisContext"));

    for (name, src_bad) in [
        (
            "async_custom_not_found_in_mw_guard",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/secret/*", async (c, next) => {
  if (c.req.header("x-key") !== "ok") return c.notFound();
  await next();
});
app.get("/secret/data", (c) => c.text("ok"));
app.notFound(async (c) => c.text(await Promise.resolve("async-nf"), 404));
export default app;
"#,
        ),
        (
            "route_index_custom_not_found_in_mw_guard",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/secret/*", async (c, next) => {
  if (c.req.header("x-key") !== "ok") return c.notFound();
  await next();
});
app.get("/secret/data", (c) => c.text("ok"));
app.notFound((c) => c.json({ idx: c.req.routeIndex }, 404));
export default app;
"#,
        ),
        (
            "stepped_custom_not_found_in_mw_guard",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/secret/*", async (c, next) => {
  if (c.req.header("x-key") !== "ok") return c.notFound();
  await next();
});
app.get("/secret/data", (c) => c.text("ok"));
app.notFound((c) => {
  if (c.req.header("accept") === "application/json") return c.json({ nf: true }, 404);
  return c.text("nf", 404);
});
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn hono_route_helpers_in_middlewares_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { routePath, baseRoutePath, basePath } from "hono/route";

const app = new Hono();

app.use("/api/*", async (c, next) => {
  if (c.req.header("x-deny") === "1") {
    return c.json({ denied: routePath(c), base: basePath(c), brp: baseRoutePath(c) }, 403);
  }
  c.header("x-mw-rp", routePath(c));
  c.header("x-mw-rp-idx", routePath(c, c.req.routeIndex));
  c.header("x-mw-brp", baseRoutePath(c));
  c.header("x-mw-bp", basePath(c));
  await next();
  c.header("x-post-rp", routePath(c));
});

app.get("/api/users/:id", (c) =>
  c.json({ id: c.req.param("id"), rp: routePath(c), bp: basePath(c) })
);

const sub = new Hono().basePath("/v1");
sub.use("*", async (c, next) => {
  c.header("x-sub-rp", routePath(c));
  c.header("x-sub-brp", baseRoutePath(c));
  c.header("x-sub-bp", basePath(c));
  await next();
});
sub.get("/items/:slug", (c) =>
  c.json({ slug: c.req.param("slug"), rp: routePath(c), bp: basePath(c) })
);
app.route("/shop", sub);

app.use(
  "/comb/*",
  except(
    (c) => routePath(c) === "/comb/*" && c.req.header("x-skip") === "1",
    async (c, next) => {
      if (c.req.header("x-block") === "1") {
        return c.text("blocked:" + routePath(c), 403);
      }
      await next();
      c.header("x-comb-rp", routePath(c));
    }
  )
);
app.get("/comb/ok", (c) => c.text("comb-ok"));

export default app;
"#;

    let out = compile_source(
        src_ok,
        "hono_route_mw_ok.ts",
        &CompileOptions::default(),
    )
    .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context for hono/route helpers inside middlewares and except() predicates:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/route"),
        "expected hono/route import to be pruned:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/combine"),
        "expected hono/combine import to be pruned:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("__PYRIS_MW_ROUTE_PATH__")
            && !out.code.contains("__PYRIS_MW_BASE_ROUTE_PATH__")
            && !out.code.contains("__PYRIS_MW_BASE_PATH__"),
        "expected all hono/route placeholders to be resolved:\n{}",
        out.code
    );

    // Soundness fallbacks:
    // 1. Dynamic basePath (`/:org`) calling `basePath(c)` in middleware -> runtime prefix slice required
    // 2. Non-self 2nd argument `routePath(c, -1)` in middleware -> depends on downstream route / 404
    // 3. `matchedRoutes(c)` in middleware -> full chain array varies per matched route / 404
    for (name, src_bad) in [
        (
            "dynamic_base_path_in_mw",
            r#"
import { Hono } from "hono";
import { basePath } from "hono/route";
const app = new Hono().basePath("/:org");
app.use("*", async (c, next) => {
  c.header("x-bp", basePath(c));
  await next();
});
app.get("/info", (c) => c.text("ok"));
export default app;
"#,
        ),
        (
            "route_path_neg_index_in_mw",
            r#"
import { Hono } from "hono";
import { routePath } from "hono/route";
const app = new Hono();
app.use("/api/*", async (c, next) => {
  c.header("x-last-rp", routePath(c, -1));
  await next();
});
app.get("/api/a", (c) => c.text("a"));
export default app;
"#,
        ),
        (
            "matched_routes_in_mw",
            r#"
import { Hono } from "hono";
import { matchedRoutes } from "hono/route";
const app = new Hono();
app.use("/api/*", async (c, next) => {
  c.header("x-mr-len", String(matchedRoutes(c).length));
  await next();
});
app.get("/api/a", (c) => c.text("a"));
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
        assert!(
            !out_bad.code.contains("__PYRIS_MW_BASE_PATH__")
                && !out_bad.code.contains("__PYRIS_MW_ROUTE_PATH__")
                && !out_bad.code.contains("__PYRIS_MW_BASE_ROUTE_PATH__"),
            "expected no leaked placeholder in fallback output for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn c_req_valid_in_middlewares_and_soundness_fallbacks() {
    let src_ok = r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { validator } from "hono/validator";
import { except } from "hono/combine";
import { z } from "zod";
const app = new Hono();
const bodySchema = z.object({ name: z.string(), skip: z.boolean().optional() });
app.post(
  "/items",
  zValidator("json", bodySchema),
  async (c, next) => {
    const v = c.req.valid("json");
    if (v.name === "ban") return c.text("denied", 403);
    c.set("actor", v.name);
    await next();
    c.header("x-post-name", c.req.valid("json").name);
  },
  except(
    (c) => !!c.req.valid("json").skip,
    async (c, next) => {
      await next();
      c.header("x-audit", c.req.valid("json").name);
    },
  ),
  (c) => c.json({ actor: c.get("actor"), name: c.req.valid("json").name }),
);
app.get(
  "/search",
  validator("query", (value, c) => {
    const q = value["q"];
    if (!q || typeof q !== "string") return c.text("bad", 400);
    return { q };
  }),
  async (c, next) => {
    c.header("x-q", c.req.valid("query").q);
    await next();
  },
  (c) => c.text(c.req.valid("query").q),
);
export default app;
"#;
    let out = compile_source(
        src_ok,
        "mw_valid_zero_ctx.ts",
        &CompileOptions::default(),
    )
    .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for c.req.valid() in custom middlewares:\n{}",
        out.code
    );
    assert!(!out.code.contains("__PyrisContext"));
    assert!(!out.code.contains("__PYRIS_MW_VALID_"));
    assert!(
        out.code.contains("let __pyris_valid_json;"),
        "expected __pyris_valid_json hoisted for post-next() middleware:\n{}",
        out.code
    );

    for (name, src_bad) in [
        (
            "valid_before_validator",
            r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";
const app = new Hono();
const schema = z.object({ name: z.string() });
app.post(
  "/items",
  async (c, next) => {
    await next();
    const v = c.req.valid("json");
    if (v) c.header("x-outer", v.name);
  },
  zValidator("json", schema),
  (c) => c.text(c.req.valid("json").name),
);
export default app;
"#,
        ),
        (
            "valid_without_any_validator",
            r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/api/*", async (c, next) => {
  const v = c.req.valid("json");
  c.header("x-v", String(v));
  await next();
});
app.get("/api/a", (c) => c.text("a"));
export default app;
"#,
        ),
        (
            "valid_in_official_except_skip_cond",
            r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { except } from "hono/combine";
import { etag } from "hono/etag";
import { z } from "zod";
const app = new Hono();
const schema = z.object({ skip: z.boolean().optional() });
app.post(
  "/items",
  zValidator("json", schema),
  except((c) => !!c.req.valid("json").skip, etag()),
  (c) => c.text("ok"),
);
export default app;
"#,
        ),
    ] {
        let out_bad = compile_source(src_bad, &format!("{name}.ts"), &CompileOptions::default())
            .expect("compile_source should succeed");
        assert!(
            !out_bad.report.context_eliminated,
            "expected safe fallback for {name}:\n{}",
            out_bad.code
        );
        assert!(
            !out_bad.code.contains("__PYRIS_MW_VALID_"),
            "expected no leaked __PYRIS_MW_VALID_ placeholder for {name}:\n{}",
            out_bad.code
        );
    }
}

#[test]
fn http_exception_preserves_headers_and_omits_spurious_content_type() {
    let src_zc = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";

const app = new Hono();
app.use("*", async (c, next) => {
  c.header("X-MW", "outer");
  await next();
});
app.get("/static-hdr", (c) => {
  c.header("X-Pre", "yes");
  throw new HTTPException(403, { message: "denied" });
});
app.get("/dyn-hdr", (c) => {
  c.header("X-Pre-Dyn", c.req.query("v") ?? "none");
  throw new HTTPException(403, { message: "denied-dyn" });
});
export default app;
"#;
    let out_zc = compile_source(src_zc, "http_exc_zc.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_zc.report.context_eliminated,
        "expected Zero-Context for HTTPException with preceding headers:\n{}",
        out_zc.code
    );
    assert!(
        out_zc.code.contains(r#"{ status: 403, headers: new Headers({ "x-mw": "outer" }) }"#)
            && out_zc.code.contains(
                r#"{ status: 403, headers: new Headers({ "x-mw": "outer", "x-pre": "yes" }) }"#
            ),
        "expected 403 HTTPException headers to preserve x-mw/x-pre without spurious content-type:\n{}",
        out_zc.code
    );

    let src_fb = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";

const makeRes = () => new Response("custom", { status: 403, headers: { "X-Only": "1" } });
const app = new Hono();
app.get("/custom-res", (c) => {
  c.header("X-Pre", "yes");
  throw new HTTPException(403, {
    res: makeRes(),
  });
});
export default app;
"#;
    let out_fb = compile_source(src_fb, "http_exc_fb.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_fb.code.contains("c.newResponse(__r.body, __r)"),
        "expected fallback __pyris_on_error to merge headers via c.newResponse:\n{}",
        out_fb.code
    );
    assert!(
        out_fb.code.contains("newResponse(data, arg, headers)"),
        "expected __PyrisContext.newResponse emitted for default __pyris_on_error:\n{}",
        out_fb.code
    );
}

#[test]
fn http_exception_with_res_response_fuses_zero_context_and_prunes_import() {
    let src_zc = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.use("/g/*", async (c, next) => {
  if (!c.req.header("x-key")) {
    throw new HTTPException(403, {
      res: Response.json({ error: "forbidden" }, { status: 400, headers: { "X-Err": "mw" } }),
    });
  }
  await next();
});
app.get("/g/ok", (c) => c.json({ ok: true }));
app.get("/raw", (c) => {
  c.header("X-Pre", "1");
  throw new HTTPException(401, {
    res: new Response("denied", { status: 403, headers: { "X-Raw": "yes" } }),
  });
});
export default app;
"#;
    let out_zc = compile_source(src_zc, "http_exc_res_zc.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_zc.report.context_eliminated,
        "expected Zero-Context for HTTPException({{ res }}):\n{}",
        out_zc.code
    );
    assert!(
        !out_zc.code.contains("hono/http-exception"),
        "expected hono/http-exception import pruned:\n{}",
        out_zc.code
    );
    assert!(
        out_zc.code.contains("application/json;charset=utf-8"),
        "expected Web Standards Response.json content-type:\n{}",
        out_zc.code
    );

    // Soundness: opaque res expression falls back safely to __PyrisContext
    let src_fb = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
declare function makeErrRes(): Response;
const app = new Hono();
app.get("/opaque", (c) => {
  c.header("X-Pre", "1");
  throw new HTTPException(403, { res: makeErrRes() });
});
export default app;
"#;
    let out_fb = compile_source(src_fb, "http_exc_res_fb.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_fb.report.context_eliminated,
        "expected safe fallback for opaque HTTPException res:\n{}",
        out_fb.code
    );
}

#[test]
fn http_exception_dynamic_res_headers_and_status_fuses_zero_context() {
    let src_zc = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.use("/g/*", async (c, next) => {
  const retry = c.req.header("x-retry") ?? "60";
  if (c.req.header("x-limit") === "1") {
    throw new HTTPException(429, {
      res: Response.json(
        { error: "rate-limited" },
        { status: 400, headers: { "Retry-After": retry, "X-Path": c.req.path } }
      ),
    });
  }
  await next();
});
app.get("/g/ok", (c) => c.text("ok"));
app.get("/dyn-raw", (c) => {
  c.header("X-Same", "from-ctx");
  c.header("Set-Cookie", "a=1", { append: true });
  throw new HTTPException(403, {
    res: new Response("denied", {
      headers: {
        "X-Same": c.req.query("v") ?? "from-res",
        "Set-Cookie": "b=" + (c.req.query("b") ?? "2"),
      },
    }),
  });
});
app.get("/dyn-status", (c) => {
  const code = c.req.query("hard") === "1" ? 503 : 422;
  throw new HTTPException(code as any, {
    res: Response.json({ code }, { headers: { "X-Code": String(code) } }),
  });
});
export default app;
"#;
    let out_zc = compile_source(src_zc, "http_exc_dyn_zc.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_zc.report.context_eliminated,
        "expected Zero-Context for dynamic HTTPException res.headers + status:\n{}",
        out_zc.code
    );
    assert!(
        !out_zc.code.contains("hono/http-exception"),
        "expected hono/http-exception import pruned:\n{}",
        out_zc.code
    );
    assert!(
        !out_zc.code.contains("__PYRIS_MW_"),
        "expected custom guard local variable rewritten in dyn_headers:\n{}",
        out_zc.code
    );

    // Soundness: dynamic `status` inside `res` init falls back safely so side effects aren't dropped
    let src_fb = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
declare function sideEffectStatus(): number;
const app = new Hono();
app.get("/side-effect", (c) => {
  c.header("X-Pre", "1");
  throw new HTTPException(429, {
    res: new Response("x", { status: sideEffectStatus() }),
  });
});
export default app;
"#;
    let out_fb = compile_source(src_fb, "http_exc_dyn_fb.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_fb.report.context_eliminated,
        "expected safe fallback when res init has dynamic status expression:\n{}",
        out_fb.code
    );
}

#[test]
fn headers_init_tuple_array_and_new_headers_fuse_zero_context() {
    let src_zc = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";

const app = new Hono();
app.get("/tuple", (c) => {
  const code = c.req.query("c") === "202" ? 202 : 201;
  return new Response("ok", {
    status: code,
    headers: [
      ["X-One", "1"],
      ["X-Dup", "a"],
      ["X-Dup", "b"],
      ["Set-Cookie", "a=1"],
      ["Set-Cookie", "b=" + (c.req.query("b") ?? "2")],
    ],
  });
});
app.get("/nh", (c) => {
  return Response.json(
    { ok: true },
    { status: 201, headers: new Headers({ "X-A": "1", "X-B": c.req.query("b") ?? "2" }) }
  );
});
app.get("/empty", () => new Response("e", { headers: new Headers() }));
app.get("/exc", (c) => {
  c.header("X-Pre", "1");
  throw new HTTPException(429, {
    res: Response.json({ err: 1 }, { headers: [["Retry-After", c.req.query("r") ?? "30"]] }),
  });
});
export default app;
"#;
    let out_zc = compile_source(src_zc, "headers_init_zc.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_zc.report.context_eliminated,
        "expected Zero-Context for Web Standards HeadersInit (tuple array + new Headers):\n{}",
        out_zc.code
    );
    assert!(
        !out_zc.code.contains("hono/http-exception"),
        "expected hono/http-exception import pruned:\n{}",
        out_zc.code
    );

    // Soundness: opaque Headers variable falls back safely
    let src_fb = r#"
import { Hono } from "hono";
declare const sharedHeaders: Headers;
const app = new Hono();
app.get("/opaque", () => new Response("ok", { headers: new Headers(sharedHeaders) }));
export default app;
"#;
    let out_fb = compile_source(src_fb, "headers_init_fb.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_fb.report.context_eliminated,
        "expected safe fallback for opaque new Headers(var):\n{}",
        out_fb.code
    );
}

#[test]
fn header_record_array_values_emit_multi_headers_and_fold_static_zero_context() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/static", (c) =>
  c.text("ok", 200, {
    "Set-Cookie": ["a=1", "b=2"],
    "X-Multi": ["v1", "v2"],
  })
);
app.get("/dyn", (c) =>
  c.json({ ok: true }, 201, {
    "Set-Cookie": ["a=1", "b=" + (c.req.query("b") ?? "2")],
    "X-Multi": ["v1", c.req.query("m") ?? "v2"],
  })
);
app.get("/var", (c) => {
  const cookies = ["c=1", "c=2"];
  return c.newResponse("raw", 200, { "Set-Cookie": cookies });
});
export default app;
"#;
    let out = compile_source(src, "header_record_arr.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context for HeaderRecord string[] array values:\n{}",
        out.code
    );
    // All-static X-Multi folds into comma-space joined static header
    assert!(
        out.code.contains("v1, v2"),
        "expected static X-Multi array to fold into \"v1, v2\":\n{}",
        out.code
    );
    // Dynamic array emits set (for index 0) + append (for index > 0), not array literal passed to headers.set
    assert!(
        out.code.contains(".set(\"set-cookie\", \"a=1\")"),
        "expected dynamic Set-Cookie array index 0 to emit headers.set (clearing prior Set-Cookie):\n{}",
        out.code
    );
    assert!(
        out.code.contains(".append(\"set-cookie\""),
        "expected dynamic Set-Cookie array index > 0 to emit headers.append:\n{}",
        out.code
    );
    // Dynamic variable emits Array.isArray guard
    assert!(
        out.code.contains("Array.isArray("),
        "expected runtime Array.isArray guard for non-literal HeaderRecord variable:\n{}",
        out.code
    );

    // Soundness: spread inside array falls back safely
    let src_spread = r#"
import { Hono } from "hono";
declare const extra: string[];
const app = new Hono();
app.get("/spread", (c) => c.text("ok", 200, { "Set-Cookie": ["a=1", ...extra] }));
export default app;
"#;
    let out_fb = compile_source(src_spread, "header_record_spread.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_fb.report.context_eliminated,
        "expected safe fallback for spread element in HeaderRecord array:\n{}",
        out_fb.code
    );
}

#[test]
fn inline_throw_on_error_tdz_err_identifier_boundary_detection() {
    // Non-zero index `err` inside ternary expression (`idx > 0`, preceded by space)
    // must trigger IIFE `((err) => ...)` (avoids `{ const err = ...; }` TDZ ReferenceError)
    let src_tdz = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", poweredBy());
app.onError((e, c) => c.text("caught:" + e.message, 500));
app.get("/paren", (c) => {
  try {
    if (c.req.query("x")) throw new Error("boom");
    return c.text("ok");
  } catch (err) {
    throw c.req.query("a") ? err : new Error("alt");
  }
});
export default app;
"#;
    let out_tdz = compile_source(src_tdz, "throw_tdz_paren.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_tdz.report.context_eliminated,
        "expected Zero-Context for parenthesized rethrow:\n{}",
        out_tdz.code
    );
    assert!(
        out_tdz.code.contains("return ((err) => {"),
        "expected TDZ-safe IIFE wrapper for `throw (err)`:\n{}",
        out_tdz.code
    );

    // Identifiers `_err` and `$err` must NOT be misclassified as bare `err`
    let src_ident = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
const app = new Hono();
app.use("*", poweredBy());
app.onError((e, c) => c.text("caught:" + e.message, 500));
app.get("/under", () => {
  const _err = new Error("u");
  throw _err;
});
app.get("/dollar", () => {
  const $err = new Error("d");
  throw $err;
});
export default app;
"#;
    let out_ident = compile_source(src_ident, "throw_ident_bound.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ident.report.context_eliminated,
        "expected Zero-Context for _err / $err throws:\n{}",
        out_ident.code
    );
    assert!(
        out_ident.code.contains("{ const err = _err;"),
        "expected direct block binding for `_err` (not IIFE):\n{}",
        out_ident.code
    );
    assert!(
        out_ident.code.contains("{ const err = $err;"),
        "expected direct block binding for `$err` (not IIFE):\n{}",
        out_ident.code
    );
}

#[test]
fn redirect_dynamic_fuses_with_middlewares_headers_and_post_location_override() {
    let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { setCookie } from "hono/cookie";

const app = new Hono();
app.use("*", poweredBy());

app.get("/dyn/:id", (c) => {
  c.header("Location", "/old");
  c.header("Set-Cookie", "a=1", { append: true });
  setCookie(c, "b", "2");
  return c.redirect("/items/" + c.req.param("id"), 307);
});

app.use("/post-loc/*", async (c, next) => {
  await next();
  c.header("Location", "/post-wins");
});
app.get("/post-loc/:id", (c) => c.redirect("/ignored/" + c.req.param("id")));

app.get("/dyn-status/:id", (c) => {
  const st = c.req.query("p") === "1" ? 301 : 302;
  return c.redirect("/go/" + c.req.param("id"), st);
});

export default app;
"#;
    let out = compile_source(src, "redirect_dyn_fused.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected 100% Zero-Context for fused RedirectDynamic:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("/old"),
        "preceding static Location header must be stripped on c.redirect():\n{}",
        out.code
    );
    assert!(
        out.code.contains("new Response(null,"),
        "fused RedirectDynamic must emit null HTTP response body:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__r.headers.set(\"location\","),
        "fused RedirectDynamic must set location header dynamically:\n{}",
        out.code
    );
}

#[test]
fn except_custom_mw_with_pre_headers_setcookie_and_early_guard_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { HTTPException } from "hono/http-exception";
import { setCookie } from "hono/cookie";

const app = new Hono();
app.use(
  "/b/*",
  except((c) => c.req.header("x-skip") === "1", async (c, next) => {
    const trace = c.req.header("x-id") ?? "none";
    c.header("X-Trace", trace);
    setCookie(c, "seen", "1");
    if (!c.req.header("x-key")) {
      throw new HTTPException(401, { message: "denied" });
    }
    await next();
    c.header("X-Post", "after");
  })
);
app.get("/b/item", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "except_pre_hdr_guard.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected 100% Zero-Context for except(pred, customMw) with pre-next headers, setCookie, guard, and post-next:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/combine") && !out.code.contains("hono/http-exception") && !out.code.contains("hono/cookie"),
        "fused official imports must be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_chd_"),
        "pre-next headers under except(pred) must lift into hoisted __pyris_chd variables:\n{}",
        out.code
    );
}

#[test]
fn pre_next_custom_mw_header_append_and_conditional_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { HTTPException } from "hono/http-exception";

const app = new Hono();
app.use("/a/*", async (c, next) => {
  c.header("Vary", "Accept-Encoding", { append: true });
  c.header("Vary", c.req.header("x-vary") ?? "Origin", { append: true });
  await next();
});
app.use("/b/*", async (c, next) => {
  c.header("X-Tag", "outer");
  await next();
});
app.use("/b/*", async (c, next) => {
  c.header("X-Tag", c.req.header("x-tag") ?? "inner", { append: true });
  if (c.req.header("x-stop") === "1") {
    throw new HTTPException(401, { message: "denied" });
  }
  await next();
});
app.use(
  "/d/*",
  except((c) => c.req.header("x-skip") === "1", async (c, next) => {
    if (c.req.header("x-extra") === "1") {
      c.header("Vary", "X-Extra", { append: true });
    }
    c.header("Vary", "Accept-Language", { append: true });
    await next();
  })
);
app.get("/a/plain", (c) => c.text("ok"));
app.get("/a/override", (c) => {
  c.header("Vary", "Only");
  return c.text("over");
});
app.get("/b/ok", (c) => c.text("b-ok"));
app.get("/d/item", (c) => c.text("d-ok"));
export default app;
"#;
    let out = compile_source(src, "pre_next_header_append.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected 100% Zero-Context for pre-next c.header(..., {{ append: true }}):\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/combine") && !out.code.contains("hono/http-exception"),
        "fused official imports must be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains(".headers.append(\"vary\","),
        "expected .headers.append(\"vary\", ...) emission:\n{}",
        out.code
    );
}

#[test]
fn pre_next_custom_mw_header_append_vary_with_cors_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";

const app = new Hono();
app.use("/c/*", cors({ origin: "https://app.example.com" }));
app.use("/c/*", async (c, next) => {
  c.header("Vary", "Accept-Encoding", { append: true });
  await next();
});
app.get("/c/item", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "pre_next_append_cors_vary.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "pre-next Vary append combined with unconditional cors() must fuse to Zero-Context:\n{}",
        out.code
    );
    let idx_ae = out
        .code
        .find(".headers.append(\"vary\", \"Accept-Encoding\")")
        .expect("expected Accept-Encoding append");
    let idx_origin = out
        .code
        .find(".headers.append(\"vary\", \"Origin\")")
        .expect("expected trailing Origin append");
    assert!(
        idx_ae < idx_origin,
        "expected Accept-Encoding before Origin:\n{}",
        out.code
    );

    // Conditional cors() via except() + pre-next Vary append still falls back safely.
    let cond_src = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
import { except } from "hono/combine";

const app = new Hono();
app.use("/c/*", except((c) => c.req.header("x-no-cors") === "1", cors({ origin: "https://app.example.com" })));
app.use("/c/*", async (c, next) => {
  c.header("Vary", "Accept-Encoding", { append: true });
  await next();
});
app.get("/c/item", (c) => c.text("ok"));
export default app;
"#;
    let cond_out = compile_source(
        cond_src,
        "pre_next_append_cond_cors_vary.ts",
        &CompileOptions::default(),
    )
    .expect("compile_source should succeed");
    assert!(
        !cond_out.report.context_eliminated,
        "conditional cors() combined with pre-next Vary append must fall back safely:\n{}",
        cond_out.code
    );
}

#[test]
fn yusaburi_c88_combine_except_nested_multi_guard_array_pred_and_404_hoist_jwt() {
    // 1. Multi-mw except(c1, poweredBy(), except(c2, every(secureHeaders(), requestId()))) (hits collect_except_leaves L777),
    //    multi-guard except(pred, bearerAuth, basicAuth) (hits build_except_some_branches L570),
    //    and 2-element array condition except(["/multi/open", pred], ...) (hits L122).
    let src = r#"
import { Hono } from "hono";
import { except, every } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { requestId } from "hono/request-id";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";

const app = new Hono();
app.use(
  "/nested/*",
  except(
    (c) => c.req.header("x-outer") === "1",
    poweredBy(),
    except(
      (c) => c.req.header("x-inner") === "1",
      every(secureHeaders(), requestId())
    )
  )
);
app.use(
  "/multi/*",
  except(
    ["/multi/open", (c) => c.req.header("x-bypass") === "1"],
    bearerAuth({ token: "secret-tok" }),
    basicAuth({ username: "admin", password: "pw" })
  )
);
app.get("/nested/item", (c) => c.text("n"));
app.get("/multi/open", (c) => c.text("open"));
app.get("/multi/priv", (c) => c.text("priv"));
export default app;
"#;
    let out = compile_source(src, "yusaburi_c88_combine.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for nested except() + every() + multi-guard + array condition:\n{}",
        out.code
    );
    assert!(
        out.code.contains("x-outer") && out.code.contains("x-inner"),
        "both outer and inner nested except() predicates must be emitted:\n{}",
        out.code
    );
    assert!(
        out.code.contains("/multi/open") && out.code.contains("x-bypass"),
        "both array condition elements (/multi/open and x-bypass) must be emitted:\n{}",
        out.code
    );
    assert!(
        out.code.contains("Bearer") && out.code.contains("Basic"),
        "both bearerAuth and basicAuth guards in multi-guard except() must be emitted:\n{}",
        out.code
    );

    // 2. Scoped unified 404 path (emit_sync_404_guards L82): except(pred, customMw) pre-next header hoist.
    let src_nf_hoist = r#"
import { Hono } from "hono";
import { except } from "hono/combine";

const app = new Hono();
app.use(
  "/scoped/*",
  except((c) => c.req.header("x-skip") === "1", async (c, next) => {
    c.header("X-NF", c.req.header("x-id") ?? "0");
    await next();
  })
);
app.get("/scoped/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_nf_hoist =
        compile_source(src_nf_hoist, "yusaburi_c88_nf_hoist.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        out_nf_hoist.report.context_eliminated,
        "expected Zero-Context fusion for scoped except(pred, customMw) + unified 404:\n{}",
        out_nf_hoist.code
    );
    let last_route_end = out_nf_hoist
        .code
        .find("if (pathname === \"/scoped/ok\")")
        .and_then(|pos| out_nf_hoist.code[pos..].find("\n    }\n").map(|off| pos + off))
        .unwrap_or(0);
    let nf_tail = &out_nf_hoist.code[last_route_end..];
    let decl_pos = nf_tail.find("let __pyris_chd").expect("404 branch must declare let __pyris_chd");
    let skip_pos = nf_tail.find("if (!(").expect("404 branch must contain skip guard");
    assert!(
        decl_pos < skip_pos,
        "unified 404 branch must hoist `let __pyris_chd...;` BEFORE `if (!(` skip guard:\n{}",
        nf_tail
    );

    // 3. Global 404 path: single jwt() promoted payload variable name (`__pyris_jwt_0`) consumed by a downstream middleware.
    let src_nf_jwt = r#"
import { Hono } from "hono";
import { jwt } from "hono/jwt";

const app = new Hono();
app.use("*", jwt({ secret: "s3cr3t", alg: "HS256" }));
app.use("*", async (c, next) => {
  c.header("X-Sub", String(c.get("jwtPayload")));
  await next();
});
app.get("/ok", (c) => c.json({ payload: c.get("jwtPayload") }));
export default app;
"#;
    let out_nf_jwt =
        compile_source(src_nf_jwt, "yusaburi_c88_nf_jwt.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        out_nf_jwt.report.context_eliminated,
        "expected Zero-Context fusion for global jwt + downstream custom mw on 404:\n{}",
        out_nf_jwt.code
    );
    let jwt_route_end = out_nf_jwt
        .code
        .find("if (pathname === \"/ok\")")
        .and_then(|pos| out_nf_jwt.code[pos..].find("\n    }\n").map(|off| pos + off))
        .unwrap_or(0);
    let jwt_nf_tail = &out_nf_jwt.code[jwt_route_end..];
    assert!(
        jwt_nf_tail.contains("String(__pyris_jwt_0)") && !jwt_nf_tail.contains("__pyris_jwt_0_0"),
        "single jwt() in 404 handler must bind promoted jwtPayload to __pyris_jwt_0:\n{}",
        jwt_nf_tail
    );
}

#[test]
fn named_const_function_and_combine_inner_bindings_zero_context_and_soundness() {
    // 1. Named const/function handlers, middlewares, pure official factories, hono/combine inner ids,
    //    dead-binding pruning, and exported binding preservation.
    let src_ok = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
import { bearerAuth } from "hono/bearer-auth";
import { every, some, except } from "hono/combine";
const app = new Hono();
const helper = (x: string) => x.toUpperCase();
const apiCors = cors({ origin: "https://example.com" });
const authA = bearerAuth({ token: "a" });
const authB = bearerAuth({ token: "b" });
const isPub = (c: any) => c.req.header("x-pub") === "1";
const addHdr = async (c: any, next: any) => { c.header("X-Add", "1"); await next(); };
const combined = every(apiCors, addHdr);
const anyAuth = some(authA, authB);
const guarded = except([isPub, "/open"], anyAuth);
app.use("/api/*", combined);
app.use("/api/*", guarded);
export const exportedHandler = (c: any) => c.text(helper("ok"));
app.get("/api/x", exportedHandler);
app.get("/hoisted", hoistedFn);
function hoistedFn(c: any) { return c.text("hoisted"); }
export default app;
"#;
    let out_ok = compile_source(src_ok, "named_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for named const/function/combine bindings:\n{}",
        out_ok.code
    );
    assert!(!out_ok.code.contains("__PyrisContext"));
    assert!(!out_ok.code.contains("hono/combine"));
    assert!(!out_ok.code.contains("hono/cors"));
    assert!(!out_ok.code.contains("hono/bearer-auth"));
    assert!(
        out_ok.code.contains("export const exportedHandler"),
        "exported binding must stay exported:\n{}",
        out_ok.code
    );
    assert!(
        out_ok.code.contains("const helper ="),
        "unrelated helper function must never be pruned:\n{}",
        out_ok.code
    );
    assert!(
        !out_ok.code.contains("const combined =") && !out_ok.code.contains("function hoistedFn"),
        "fully substituted private bindings should be pruned:\n{}",
        out_ok.code
    );

    // 2. Soundness: reassigned `function` declaration must NOT be inlined.
    let src_reassigned = r#"
import { Hono } from "hono";
const app = new Hono();
function mutableHandler(c: any) { return c.text("v1"); }
mutableHandler = (c: any) => c.text("v2");
app.get("/m", mutableHandler);
export default app;
"#;
    let out_reassigned =
        compile_source(src_reassigned, "named_reassigned.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        !out_reassigned.report.context_eliminated,
        "reassigned function declaration must fall back safely:\n{}",
        out_reassigned.code
    );

    // 3. Soundness: impure official factory call (unknown call expression in args) must NOT be inlined.
    let src_impure = r#"
import { Hono } from "hono";
import { cors } from "hono/cors";
const app = new Hono();
declare function computeOrigin(): string;
const dynCors = cors({ origin: computeOrigin() });
app.use("/a/*", dynCors);
app.use("/b/*", dynCors);
app.get("/a/1", (c) => c.text("ok"));
export default app;
"#;
    let out_impure = compile_source(src_impure, "named_impure.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_impure.report.context_eliminated,
        "impure factory call must not be duplicated/inlined:\n{}",
        out_impure.code
    );
    assert!(
        out_impure.code.contains("const dynCors = cors("),
        "impure factory binding must remain intact:\n{}",
        out_impure.code
    );
}



