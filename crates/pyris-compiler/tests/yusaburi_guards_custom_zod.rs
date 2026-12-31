use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn some_branch_unconditional_throw_in_if_and_c_set_assignment() {
    // Kills mut-004 (dispatch_guards.rs:333: `if c == "true"` emits bare `break <lbl>;`,
    // never `if (true) break <lbl>;`) and mut-007 (dispatch_guards.rs:567: `k == key`
    // emits `__pyris_var_0 = "branch1";` inside `some()` branch).
    let src = r#"
import { Hono } from "hono";
import { some } from "hono/combine";
import { HTTPException } from "hono/http-exception";

const app = new Hono<{ Variables: { who: string } }>();

app.use(
  "/s/*",
  some(
    async (c, next) => {
      c.set("who", "branch1");
      if (!c.req.header("x-a")) {
        const msg = "missing-a";
        throw new HTTPException(401, { message: msg });
      }
      await next();
    },
    async (c, next) => {
      if (!c.req.header("x-b")) throw new HTTPException(401);
      await next();
    },
  ),
);

app.get("/s/ok", (c) => c.text(c.get("who")));
export default app;
"#;
    let out = compile_source(src, "some_throw_set.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion:\n{}",
        out.code
    );
    assert!(
        out.code.contains("break __pyris_some_"),
        "expected labeled break in some() throw branch:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("if (true) break"),
        "unconditional throw inside if block must emit bare `break <lbl>;`:\n{}",
        out.code
    );
    assert!(
        out.code.contains("__pyris_var_0 = \"branch1\";"),
        "c.set() inside some() branch must assign hoisted __pyris_var_0:\n{}",
        out.code
    );
}

#[test]
fn hono_validator_expr_cannot_be_response_and_direct_response_boundaries() {
    // Kills mut-005 (middleware_custom.rs:1722: `v == id.name.as_str()` skips
    // `instanceof Response` for `return value` while keeping it for other identifiers).
    let src_val = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const app = new Hono();
app.get(
  "/v",
  validator("query", (value) => value),
  (c) => c.json(c.req.valid("query")),
);
export default app;
"#;
    let out_val = compile_source(src_val, "hv_val.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(out_val.report.context_eliminated);
    assert!(
        !out_val.code.contains("instanceof Response"),
        "returning validator `value` param directly cannot be a Response:\n{}",
        out_val.code
    );

    let src_other = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

function transform(v: Record<string, string>) {
  return v.fail ? new Response("no", { status: 400 }) : v;
}

const app = new Hono();
app.get(
  "/o",
  validator("query", (value) => {
    const out = transform(value);
    return out;
  }),
  (c) => c.json(c.req.valid("query")),
);
export default app;
"#;
    let out_other = compile_source(src_other, "hv_other.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(out_other.report.context_eliminated);
    assert!(
        out_other.code.contains("instanceof Response"),
        "returning non-value local identifier must retain `instanceof Response` check:\n{}",
        out_other.code
    );

    // Kills mut-017 (middleware_custom.rs:1732: `id.name.as_str() == "Response"`).
    // `new Response(...)` as tail return must fall back, while `new Date(...)` fuses.
    let src_direct_resp = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const app = new Hono();
app.get(
  "/r",
  validator("query", () => new Response("denied", { status: 403 })),
  (c) => c.text("ok"),
);
export default app;
"#;
    let out_direct_resp =
        compile_source(src_direct_resp, "hv_resp.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        !out_direct_resp.report.context_eliminated,
        "direct `new Response(...)` tail return in hono/validator must fall back:\n{}",
        out_direct_resp.code
    );

    let src_non_resp_new = r#"
import { Hono } from "hono";
import { validator } from "hono/validator";

const app = new Hono();
app.get(
  "/d",
  validator("query", (v) => new Date(v.ts ?? "2026-01-01")),
  (c) => c.text(String(c.req.valid("query"))),
);
export default app;
"#;
    let out_non_resp_new =
        compile_source(src_non_resp_new, "hv_date.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        out_non_resp_new.report.context_eliminated,
        "non-Response `new Date(...)` tail return in hono/validator must fuse:\n{}",
        out_non_resp_new.code
    );
}

#[test]
fn custom_loop_header_preserves_let_vs_const_keyword() {
    // Kills mut-020 (middleware_custom.rs:1440: `vd.kind == VariableDeclarationKind::Const`).
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
app.use("/lp/*", async (c, next) => {
  await next();
  for (let i = 0; i < 2; i++) {
    c.header(`x-i-${i}`, String(i));
  }
});
app.get("/lp/1", (c) => c.text("ok"));
export default app;
"#;
    let out = compile_source(src, "loop_let_kw.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(out.report.context_eliminated);
    assert!(
        out.code.contains("for (let "),
        "for-loop `let` initializer must emit `for (let ...)` not `for (const ...)`:\n{}",
        out.code
    );
}

#[test]
fn zod_validator_hook_with_dynamic_redirect_guard_fuses_zero_ctx() {
    // Cycle 85: zValidator hook returning dynamic `c.redirect(dest)` now fuses into 100% Zero-Context AOT.
    let src = r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const app = new Hono();
app.get(
  "/z",
  zValidator("query", z.object({ a: z.string() }), (r, c) => {
    const dest = c.req.header("x-next") ?? "/err";
    if (!r.success) return c.redirect(dest);
  }),
  (c) => c.json(c.req.valid("query")),
);
export default app;
"#;
    let out = compile_source(src, "zv_hook_dyn_redir.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "zValidator hook with dynamic redirect must fuse into Zero-Context AOT:\n{}",
        out.code
    );
    assert!(
        out.code.contains("location: __pyris_zv0_dest"),
        "fused zValidator dynamic redirect must set dynamic location header:\n{}",
        out.code
    );
}
