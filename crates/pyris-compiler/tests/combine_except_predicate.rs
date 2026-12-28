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
