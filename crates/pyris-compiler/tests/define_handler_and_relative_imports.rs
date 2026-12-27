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

    // Form 2 (`defineHandler({ ... })`) must bail out safely without mis-unwrapping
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
        out2.code.contains("defineHandler"),
        "expected Form 2 defineHandler({{ ... }}) to stay intact:\n{}",
        out2.code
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
