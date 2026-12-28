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
fn combine_except_predicate_with_non_guard_middleware_falls_back_safely() {
    let src = r#"
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("/hdr/*", except((c) => c.req.method === "POST", poweredBy()));
app.get("/hdr/a", (c) => c.text("a"));
app.post("/hdr/b", (c) => c.text("b"));
export default app;
"#;
    let out = compile_source(src, "combine_except_fb.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.report.context_eliminated,
        "expected safe fallback for predicate except() wrapping non-guard header middleware:\n{}",
        out.code
    );
}
