use std::fs;
use std::path::PathBuf;

use pyris_compiler::{compile_file, compile_source, CompileOptions};

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pyris_cycle6_{tag}_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn define_handler_block_returns_and_form2_bailout() {
    let src = r#"
import { Hono } from "hono";
import { defineHandler, defineMiddleware, composeHandlers } from "hono/handler";

const tagMw = defineMiddleware(async (c, next) => {
  c.header("x-tag", "ok");
  await next();
});

const blockJson = defineHandler(tagMw, (c) => {
  const id = c.req.param("id");
  if (id === "0") {
    return null;
  }
  return { id, ok: true };
});

const blockHtml = defineHandler(() => {
  return "<h1>hi</h1>";
});

const app = new Hono();
app.get("/items/:id", blockJson);
app.get("/html", blockHtml);
app.get("/composed", composeHandlers(tagMw, (c) => c.text("ok")));
export default app;
"#;

    let out = compile_source(src, "app.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected 100% Zero-Context elimination:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("\"hono/handler\""),
        "expected hono/handler import to be pruned:\n{}",
        out.code
    );

    // Form 2 with Standard Schema now fuses to 100% Zero-Context AOT
    let form2_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";

const schema = { "~standard": { validate: (v: unknown) => ({ value: v }) } };
const h = defineHandler({ query: schema })((c, input) => ({ input }));
const app = new Hono();
app.get("/form2", h);
export default app;
"#;
    let out2 = compile_source(form2_src, "form2.ts", &CompileOptions::default())
        .expect("form2 should compile safely");
    assert!(
        out2.report.context_eliminated,
        "expected Standard Schema Form 2 to achieve 100% Zero-Context AOT:\n{}",
        out2.code
    );
    assert!(
        !out2.code.contains("\"hono/handler\""),
        "expected hono/handler import to be pruned for Form 2:\n{}",
        out2.code
    );
    assert!(
        out2.code.contains("__pyris_dh_val("),
        "expected __pyris_dh_val helper in Form 2 output:\n{}",
        out2.code
    );

    // Form 2 with Zero-Context-safe inline validator function `(v, c) => v` now fuses to Zero-Context AOT
    let form2_fn_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";

const h = defineHandler({ query: (v: unknown, c: any) => v })((c, input) => ({ input }));
const app = new Hono();
app.get("/form2-fn", h);
export default app;
"#;
    let out3 = compile_source(form2_fn_src, "form2-fn.ts", &CompileOptions::default())
        .expect("form2 custom validator fn should compile safely");
    assert!(
        out3.report.context_eliminated,
        "expected Zero-Context-safe inline validator fn to fuse:\n{}",
        out3.code
    );
    assert!(
        !out3.code.contains("\"hono/handler\""),
        "expected hono/handler import to be pruned for inline validator fn:\n{}",
        out3.code
    );

    // Form 2 on an app with non-inlinable async `app.onError` must safely fall back
    let form2_err_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";

const schema = { "~standard": { validate: (v: unknown) => ({ value: v }) } };
const app = new Hono();
app.onError(async (err, c) => c.json({ err: err.message }, 500));
app.get("/form2-err", defineHandler({ query: schema })((c, input) => ({ input })));
export default app;
"#;
    let out4 = compile_source(form2_err_src, "form2-err.ts", &CompileOptions::default())
        .expect("form2 with async onError should compile safely");
    assert!(
        out4.code.contains("defineHandler"),
        "expected Form 2 with non-inlinable async app.onError to stay intact:\n{}",
        out4.code
    );
}

#[test]
fn cross_file_self_contained_and_private_closure_hygiene() {
    let dir = temp_test_dir("hygiene");
    fs::write(
        dir.join("mw.ts"),
        r#"
import { createMiddleware } from "hono/factory";
import { defineMiddleware } from "hono/handler";

const PRIVATE_SECRET = "do-not-inline-me";

export const safeMw = defineMiddleware(async (c, next) => {
  c.header("x-safe", "1");
  await next();
});

export const closureMw = createMiddleware(async (c, next) => {
  if (c.req.header("x-key") !== PRIVATE_SECRET) {
    return c.text("forbidden", 403);
  }
  await next();
});
"#,
    )
    .unwrap();

    fs::write(
        dir.join("barrel.ts"),
        r#"export { safeMw as barrelSafeMw } from "./mw";"#,
    )
    .unwrap();

    let entry = dir.join("index.ts");
    fs::write(
        &entry,
        r#"
import { Hono } from "hono";
import { barrelSafeMw } from "./barrel";
import { closureMw } from "./mw";

const app = new Hono();
app.get("/safe", barrelSafeMw, (c) => c.text("ok"));
app.get("/closure", closureMw, (c) => c.text("secret"));
export default app;
"#,
    )
    .unwrap();

    let out = compile_file(&entry, &CompileOptions::default()).expect("compile_file should succeed");

    // `/safe` via barrel re-export must be 100% Zero-Context and prune `./barrel` import
    let safe_route = out
        .report
        .routes
        .iter()
        .find(|r| r.path == "/safe")
        .expect("/safe route present");
    assert!(safe_route.zero_context, "/safe should be Zero-Context");
    assert!(
        !out.code.contains("./barrel"),
        "expected fully-inlined ./barrel import to be pruned:\n{}",
        out.code
    );

    // `/closure` references PRIVATE_SECRET so `closureMw` must NOT be unsafely inlined
    assert!(
        !out.code.contains("PRIVATE_SECRET"),
        "module-private identifier must never leak into entry bundle:\n{}",
        out.code
    );
    assert!(
        out.code.contains("./mw"),
        "closureMw import from ./mw must be preserved:\n{}",
        out.code
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn define_handler_form2_response_only_explicit_response_and_undefined_returns() {
    let src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";

const RespSchema = { "~standard": { validate: (v: unknown) => ({ value: v }) } };

const respOnly = defineHandler({ response: RespSchema })((c) => {
  if (c.req.query("raw") === "1") {
    return new Response("raw-bypass", { status: 202 });
  }
  return { ok: true };
});

const undefReturn = defineHandler((c) => {
  if (c.req.query("u") === "1") {
    return undefined;
  }
  return { ok: true };
});

const rawResp = defineHandler(() => new Response("direct", { status: 201 }));

const app = new Hono();
app.get("/resp-only", respOnly);
app.get("/undef", undefReturn);
app.get("/raw", rawResp);
export default app;
"#;

    let out = compile_source(src, "form2_edge.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected 100% Zero-Context elimination:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_dh_resp("),
        "expected __pyris_dh_resp for response-only Form 2:\n{}",
        out.code
    );
    assert!(
        out.code.contains("\"raw-bypass\"") && out.code.contains("status: 202"),
        "expected explicit Response to bypass __pyris_dh_resp:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("__pyris_dh_resp((RespSchema), new Response("),
        "explicit Response must not be passed to __pyris_dh_resp:\n{}",
        out.code
    );
    assert!(
        out.code.contains("status: 204"),
        "undefined return must compile to 204 No Content:\n{}",
        out.code
    );
    assert!(
        out.code.contains("\"direct\"") && out.code.contains("status: 201"),
        "new Response(...) return must be fused directly:\n{}",
        out.code
    );

    // Non-Response `new Date(0)` and plain identifier `x` must NOT be misclassified as Response / undefined
    let non_resp_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";

const dateHandler = defineHandler(() => new Date(0));
const identHandler = defineHandler(() => {
  const x = 42;
  return x;
});
const app = new Hono();
app.get("/date", dateHandler);
app.get("/ident", identHandler);
export default app;
"#;
    let out_nr = compile_source(non_resp_src, "non_resp.ts", &CompileOptions::default())
        .expect("non-response compile should succeed");
    assert!(
        out_nr.code.contains("defineHandler"),
        "new Date(0) and unknown identifier returns must fall back safely rather than being misclassified:\n{}",
        out_nr.code
    );
    assert!(
        !out_nr.code.contains("status: 204"),
        "plain identifier `x` must not be misclassified as `undefined` (204):\n{}",
        out_nr.code
    );
}

#[test]
fn cross_file_relative_imported_factory_define_handler_and_create_handlers() {
    let dir = temp_test_dir("cross_file_factory");
    fs::write(
        dir.join("shared.ts"),
        r#"
import { createFactory } from "hono/factory";
import { defineHandler } from "hono/handler";

export const sharedFactory = createFactory({
  defaultAppOptions: { strict: false },
});

export const sharedDefine = defineHandler((c) => ({ path: c.req.path, ok: true }));

export const sharedHandlers = sharedFactory.createHandlers((c) => c.text("from-handlers"));
"#,
    )
    .unwrap();

    let entry = dir.join("index.ts");
    fs::write(
        &entry,
        r#"
import { sharedFactory, sharedDefine, sharedHandlers } from "./shared";

const app = sharedFactory.createApp();
app.get("/def", sharedDefine);
app.get("/ch", ...sharedHandlers);
export default app;
"#,
    )
    .unwrap();

    let out = compile_file(&entry, &CompileOptions::default()).expect("compile_file should succeed");
    assert!(
        out.report.context_eliminated,
        "expected 100% Zero-Context for relative-imported factory/defineHandler/createHandlers:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("./shared"),
        "expected fully-inlined ./shared import to be pruned:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("\"hono/factory\"") && !out.code.contains("\"hono/handler\""),
        "expected hono/factory & hono/handler imports to be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("\"from-handlers\""),
        "expected spread createHandlers body to be inlined:\n{}",
        out.code
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn define_handler_form2_inline_fn_tree_shaking_and_safe_fallback() {
    // 1. Pure inline validator function route tree-shakes __pyris_dh_val (0 B) and eliminates Context
    let pure_fn_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";

const app = new Hono();
app.get(
  "/pure",
  defineHandler({
    query: (v: Record<string, string>, c) => {
      if (!v.q) return c.text("missing", 400);
      return { q: v.q.toUpperCase() };
    },
  })((_c, { query }) => ({ upper: query.q }))
);
export default app;
"#;
    let out = compile_source(pure_fn_src, "dh2_inline_pure.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context for safe inline validator:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("function __pyris_dh_val("),
        "expected __pyris_dh_val to be tree-shaken when all validators are inline functions:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/handler"),
        "expected hono/handler import to be pruned:\n{}",
        out.code
    );

    // 2. Inline validator using unsupported c.req.header(...) or response returning new Response(...) must fall back safely
    let fallback_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";

const app = new Hono();
app.get(
  "/ctx-hdr",
  defineHandler({
    query: (v: Record<string, string>, c) => ({ q: v.q, ua: c.req.header("user-agent") }),
  })((_c, { query }) => query)
);
app.get(
  "/resp-raw",
  defineHandler({
    response: (r: unknown) => new Response(JSON.stringify(r), { status: 201 }),
  })(() => ({ ok: true }))
);
export default app;
"#;
    let out_fb = compile_source(fallback_src, "dh2_inline_fb.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_fb.report.context_eliminated,
        "expected safe fallback when inline validator uses c.req.header or response returns new Response:\n{}",
        out_fb.code
    );
}

#[test]
fn define_handler_form2_with_inlinable_on_error_fuses_zero_context() {
    // 1. Inlinable app.onError + defineHandler Form 2 (Standard Schema + response + inline fn) -> Zero-Context
    let src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";
import { z } from "zod";

const app = new Hono();
app.onError((err, c) => c.json({ caught: err.message, status: (err as any).status ?? 500 }, 418));

app.post(
  "/schema",
  defineHandler({
    json: z.object({ n: z.number() }),
    response: z.object({ ok: z.boolean() }),
  })((_c, { json }) => ({ ok: json.n > 0 }))
);

app.post(
  "/fn",
  defineHandler({
    json: (v: { n?: number }, c) => {
      if (!v || typeof v.n !== "number") return c.text("missing", 400);
      return { n: v.n };
    },
  })((_c, { json }) => ({ doubled: json.n * 2 }))
);
export default app;
"#;
    let out = compile_source(src, "dh2_onerror.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context for defineHandler Form 2 with inlinable app.onError:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("hono/handler"),
        "expected hono/handler import to be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("throw Object.assign(new Error("),
        "expected validation/malformed-body errors to throw HTTPException-shaped error into onError:\n{}",
        out.code
    );

    // 2. app.onError checking `instanceof HTTPException` (both ternary & block-if with err.getResponse() and custom err.status) fuses Zero-Context with real `new HTTPException(...)`
    let inst_src = r#"
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { defineHandler } from "hono/handler";
import { z } from "zod";

const app = new Hono();
app.onError((err, c) => err instanceof HTTPException ? err.getResponse() : c.text("err", 500));
app.post(
  "/schema",
  defineHandler({
    json: z.object({ n: z.number() }),
    response: z.object({ ok: z.boolean() }),
  })((_c, { json }) => ({ ok: json.n > 0 }))
);
export default app;
"#;
    let out_inst = compile_source(inst_src, "dh2_onerror_inst.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_inst.report.context_eliminated,
        "expected Zero-Context when app.onError uses instanceof HTTPException:\n{}",
        out_inst.code
    );
    assert!(
        out_inst.code.contains("new HTTPException(400,")
            && out_inst.code.contains(", HTTPException)"),
        "expected genuine HTTPException construction for 400 and 500 Form 2 errors:\n{}",
        out_inst.code
    );
    assert!(
        out_inst.code.contains("hono/http-exception"),
        "expected hono/http-exception import to be retained:\n{}",
        out_inst.code
    );

    // 3. Non-inlinable async app.onError must still safely fall back
    let async_oe_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";
import { z } from "zod";

const app = new Hono();
app.onError(async (err, c) => {
  await Promise.resolve();
  return c.text(err.message, 500);
});
app.post(
  "/schema",
  defineHandler({ json: z.object({ n: z.number() }) })((_c, { json }) => json)
);
export default app;
"#;
    let out_async_oe = compile_source(async_oe_src, "dh2_onerror_async.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_async_oe.report.context_eliminated,
        "expected safe fallback when app.onError is async:\n{}",
        out_async_oe.code
    );

    // 4. Root Form 2 route still fuses Zero-Context when a sibling sub-router defines sub.onError
    let sub_oe_src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";
import { z } from "zod";

const sub = new Hono();
sub.onError((err, c) => c.json({ sub: err.message }, 502));
sub.get("/boom", () => { throw new Error("sub-fail"); });

const app = new Hono();
app.route("/sub", sub);
app.post(
  "/root-dh",
  defineHandler({ json: z.object({ n: z.number() }) })((_c, { json }) => ({ n: json.n }))
);
export default app;
"#;
    let out_sub_oe = compile_source(sub_oe_src, "dh2_sub_onerror.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    let root_dh_report = out_sub_oe
        .report
        .routes
        .iter()
        .find(|r| r.path == "/root-dh")
        .expect("expected /root-dh route report");
    assert!(
        root_dh_report.zero_context,
        "expected root Form 2 route to fuse Zero-Context despite sibling sub.onError:\n{}",
        out_sub_oe.code
    );
}

#[test]
fn client_gen_infers_define_handler_form2_inline_validator_types() {
    let src = r#"
import { Hono } from "hono";
import { defineHandler } from "hono/handler";

const app = new Hono();
app.post(
  "/items",
  defineHandler({
    query: (v: Record<string, string>) => ({
      q: String(v.q ?? ""),
      page: Number(v.page ?? 1),
    }),
    json: (v: Record<string, unknown>, c) => {
      if (!v || typeof v.name !== "string") return c.text("bad", 400);
      return { name: String(v.name), active: Boolean(v.active) };
    },
  })((_c, { query, json }) => ({
    query: query.q,
    page: query.page,
    name: json.name,
    active: json.active,
  }))
);

app.get(
  "/wrapped",
  defineHandler({
    response: (r: unknown) => ({ wrapped: true, data: r }),
  })(() => ({ id: "abc", count: 42 }))
);
export default app;
"#;
    let client_ts = pyris_compiler::generate_client_source(src, "dh2_inline_client.ts")
        .expect("generate_client_source should succeed")
        .code;
    assert!(
        client_ts.contains("q?: string | number | boolean")
            && client_ts.contains("page?: string | number | boolean"),
        "expected inline query validator input fields in client:\n{client_ts}"
    );
    assert!(
        client_ts.contains("name: string") && client_ts.contains("active: boolean"),
        "expected inline json validator fields in client:\n{client_ts}"
    );
    assert!(
        client_ts.contains("wrapped: boolean") && client_ts.contains("id: string") && client_ts.contains("count: number"),
        "expected response transformer to propagate inner handler return type:\n{client_ts}"
    );
}
