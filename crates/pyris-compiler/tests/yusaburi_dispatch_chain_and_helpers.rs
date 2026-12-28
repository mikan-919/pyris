use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn z_validator_multi_distinct_targets_fuses_and_duplicate_target_falls_back() {
    let distinct_src = r#"
import { Hono } from "hono";
import { z } from "zod";
import { zValidator } from "@hono/zod-validator";

const app = new Hono();
app.post(
  "/items",
  zValidator("query", z.object({ tag: z.string() })),
  zValidator("json", z.object({ name: z.string() })),
  (c) => {
    const q = c.req.valid("query");
    const b = c.req.valid("json");
    return c.json({ tag: q.tag, name: b.name });
  }
);
export default app;
"#;
    let out_ok = compile_source(distinct_src, "zval_distinct.ts", &CompileOptions::default())
        .expect("compile_source distinct targets should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected distinct zValidator targets (query + json) to fuse Zero-Context:\n{}",
        out_ok.code
    );

    let dup_src = r#"
import { Hono } from "hono";
import { z } from "zod";
import { zValidator } from "@hono/zod-validator";

const app = new Hono();
app.get(
  "/dup",
  zValidator("query", z.object({ a: z.string() })),
  zValidator("query", z.object({ b: z.string() })),
  (c) => c.json(c.req.valid("query"))
);
export default app;
"#;
    let out_dup = compile_source(dup_src, "zval_dup.ts", &CompileOptions::default())
        .expect("compile_source duplicate targets should succeed");
    assert!(
        !out_dup.report.context_eliminated,
        "expected duplicate zValidator target (query + query) to fall back safely:\n{}",
        out_dup.code
    );
}

#[test]
fn define_handler_form2_with_on_error_instanceof_in_body_or_preamble_emits_http_exception() {
    let body_only_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";
import { HTTPException } from "hono/http-exception";
import { z } from "zod";

const app = new Hono();
app.onError((err, c) => c.json({ http: err instanceof HTTPException }, 400));

const h = defineHandler({ query: z.object({ id: z.string() }) })(
  (c, { query }) => c.json({ id: query.id })
);
app.get("/b", h);
export default app;
"#;
    let out_body = compile_source(body_only_src, "dh_oe_body.ts", &CompileOptions::default())
        .expect("compile_source body instanceof should succeed");
    assert!(
        out_body.report.context_eliminated,
        "expected Form 2 + onError(body instanceof) to fuse Zero-Context:\n{}",
        out_body.code
    );
    assert!(
        out_body.code.contains("new HTTPException("),
        "expected new HTTPException(...) when onError body_expr uses instanceof:\n{}",
        out_body.code
    );
}

#[test]
fn define_handler_form2_with_single_cors_middleware_fuses_zero_context() {
    let src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";
import { cors } from "hono/cors";
import { z } from "zod";

const app = new Hono();
const h = defineHandler({ query: z.object({ q: z.string() }) })(
  cors({ origin: "*" }),
  (c, { query }) => c.json({ q: query.q })
);
app.get("/search", h);
export default app;
"#;
    let out = compile_source(src, "dh_single_cors.ts", &CompileOptions::default())
        .expect("compile_source Form 2 + single cors should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Form 2 with single cors() middleware to fuse Zero-Context:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/cors"),
        "expected hono/cors import to be pruned:\n{}",
        out.code
    );
}
