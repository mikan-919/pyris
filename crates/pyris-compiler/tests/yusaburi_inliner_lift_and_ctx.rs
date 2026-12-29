use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn inliner_lift_assignment_targets_and_var_declarations() {
    // Kills mut-002 (local identifier reassignment allowed, raw `c = ...` rejected),
    // mut-008 (uninitialized `let x;` allowed),
    // mut-010 (`var` inside lifted block rejected),
    // mut-012 & mut-020 (`obj.prop = 1` allowed; `c.prop = 1` and `getObj(c).prop = 1` rejected),
    // mut-018 (no doubled `;;` when lifted statement already ends with `;`).
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/ok", (c) => {
  let x;
  const obj = { count: 0 };
  if (c.req.header("x-flag") === "1") {
    x = "yes";
    obj.count = 2;
    console.log("hit");
  } else {
    x = "no";
  }
  return c.text(x + ":" + String(obj.count));
});
export default app;
"#;
    let out_ok = compile_source(src_ok, "lift_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for uninitialized let + local/member assignment:\n{}",
        out_ok.code
    );
    assert!(
        !out_ok.code.contains(";;"),
        "lifted statements must not emit doubled semicolons:\n{}",
        out_ok.code
    );

    let src_assign_c = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/bad-c", (c) => {
  if (c.req.header("x-flag") === "1") {
    c = c;
  }
  return c.text("x");
});
export default app;
"#;
    let out_assign_c = compile_source(src_assign_c, "lift_bad_c.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_assign_c.report.context_eliminated,
        "assigning to context identifier `c` must fall back:\n{}",
        out_assign_c.code
    );

    let src_var = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/bad-var", (c) => {
  if (c.req.header("x-flag") === "1") {
    var leaked = 1;
  }
  return c.text("x");
});
export default app;
"#;
    let out_var = compile_source(src_var, "lift_bad_var.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_var.report.context_eliminated,
        "`var` declaration inside lifted block must fall back:\n{}",
        out_var.code
    );

    let src_c_member = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/bad-cmem", (c) => {
  if (c.req.header("x-flag") === "1") {
    (c as any).custom = 1;
  }
  return c.text("x");
});
export default app;
"#;
    let out_c_member =
        compile_source(src_c_member, "lift_bad_cmem.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        !out_c_member.report.context_eliminated,
        "assigning to `c.custom` must fall back:\n{}",
        out_c_member.code
    );

    let src_call_member = r#"
import { Hono } from "hono";
declare function getBox(ctx: unknown): { v: number };
const app = new Hono();
app.get("/bad-callmem", (c) => {
  if (c.req.header("x-flag") === "1") {
    getBox(c).v = 1;
  }
  return c.text("x");
});
export default app;
"#;
    let out_call_member =
        compile_source(src_call_member, "lift_bad_callmem.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        !out_call_member.report.context_eliminated,
        "assigning to `getBox(c).v` must fall back:\n{}",
        out_call_member.code
    );
}

#[test]
fn inliner_lift_cookie_call_arity_and_helper_distinction() {
    // Kills mut-004 (`setCookie` arity 3 vs 2) and mut-014 (non-cookie 3-arg call with `c`).
    let src_valid = r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.get("/ck", (c) => {
  if (c.req.header("x-set") === "1") {
    setCookie(c, "sid", "abc");
  }
  return c.text("ok");
});
export default app;
"#;
    let out_valid = compile_source(src_valid, "lift_ck_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_valid.report.context_eliminated,
        "3-arg setCookie inside conditional must fuse Zero-Context:\n{}",
        out_valid.code
    );

    let src_bad_arity = r#"
import { Hono } from "hono";
import { setCookie } from "hono/cookie";
const app = new Hono();
app.get("/ck2", (c) => {
  if (c.req.header("x-set") === "1") {
    (setCookie as any)(c, "sid");
  }
  return c.text("ok");
});
export default app;
"#;
    let out_bad_arity =
        compile_source(src_bad_arity, "lift_ck_arity.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        !out_bad_arity.report.context_eliminated,
        "2-arg setCookie must fall back:\n{}",
        out_bad_arity.code
    );

    let src_non_cookie = r#"
import { Hono } from "hono";
declare function customHelper(c: unknown, a: string, b: string): void;
const app = new Hono();
app.get("/non-ck", (c) => {
  if (c.req.header("x-set") === "1") {
    customHelper(c, "sid", "abc");
  }
  return c.text("ok");
});
export default app;
"#;
    let out_non_cookie =
        compile_source(src_non_cookie, "lift_non_ck.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        !out_non_cookie.report.context_eliminated,
        "3-arg non-cookie helper passing raw `c` must fall back:\n{}",
        out_non_cookie.code
    );
}

#[test]
fn inliner_lift_conditional_c_set_outer_binding_and_multi_key_isolation() {
    // Kills mut-006 (outer promoted var lookup matches exact key, not another key)
    // and mut-024 (per-branch ctx_vars lookup matches exact key, not another key).
    let src = r#"
import { Hono } from "hono";
const app = new Hono<{ Variables: { other: string; role: string; tag?: string } }>();
app.use("*", async (c, next) => {
  c.set("role", "guest");
  c.set("other", "noise");
  await next();
});
app.get("/cond", (c) => {
  if (c.req.header("x-admin") === "1") {
    c.set("role", "admin");
    c.set("tag", "vip");
  }
  return c.json({ role: c.get("role"), tag: c.get("tag") ?? "none" });
});
export default app;
"#;
    let out = compile_source(src, "lift_cset_multi.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out.report.context_eliminated,
        "expected Zero-Context fusion for conditional c.set() over outer promoted vars:\n{}",
        out.code
    );
    assert!(
        out.code.contains("let __pyris_cv2 = \"guest\";"),
        "hoisted conditional var for `role` must initialize from outer `\"guest\"`, not `\"noise\"`:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("= \"noise\""),
        "hoisted conditional var must never pick unrelated `\"noise\"` outer binding:\n{}",
        out.code
    );
    assert!(
        out.code.contains("let __pyris_cv0 = \"admin\";")
            && out.code.contains("let __pyris_cv1 = \"vip\";")
            && out.code.contains("__pyris_cv2 = __pyris_cv0;")
            && out.code.contains("__pyris_cv3 = __pyris_cv1;"),
        "each conditional c.set() key must bind to its own branch variable without cross-key swapping:\n{}",
        out.code
    );
}

#[test]
fn inliner_ctx_rejects_bare_c_identifier_and_binary_rhs_c() {
    // Kills mut-013 (bare `c` identifier) and mut-019 (binary expr with valid LHS and bare `c` RHS).
    let src_bare = r#"
import { Hono } from "hono";
declare function inspectCtx(ctx: unknown): string;
const app = new Hono();
app.get("/bare", (c) => c.text(inspectCtx(c)));
export default app;
"#;
    let out_bare = compile_source(src_bare, "ctx_bare.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_bare.report.context_eliminated,
        "passing bare `c` to external function must fall back:\n{}",
        out_bare.code
    );

    let src_bin = r#"
import { Hono } from "hono";
declare function inspectCtx(ctx: unknown): string;
const app = new Hono();
app.get("/bin", (c) => c.text("prefix:" + inspectCtx(c)));
export default app;
"#;
    let out_bin = compile_source(src_bin, "ctx_bin.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out_bin.report.context_eliminated,
        "binary expression with bare `c` on RHS must fall back:\n{}",
        out_bin.code
    );
}

#[test]
fn inliner_lift_for_of_targets_and_branch_uninit_let() {
    // Kills mut-002 (`for (x of ...)`), mut-008 (uninitialized `let y;` inside returning branch),
    // mut-012 & mut-020 (`for (obj.k of ...)` allowed; `for (c.k of ...)` and `for (getBox(c).k of ...)` rejected),
    // and mut-018 (`lift_rewritten_non_returning_stmt` must not append `;` after closing `}`).
    let src_ok = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/for-ok", (c) => {
  let x = 0;
  let sum = 0;
  const box = { last: 0 };
  for (x of [1, 2, 3]) {
    sum += x;
  }
  for (box.last of [4, 5]) {
    sum += box.last;
  }
  if (c.req.header("x-early") === "1") {
    let msg;
    msg = "early:" + String(sum);
    return c.text(msg);
  }
  return c.text(String(sum) + ":" + String(box.last));
});
export default app;
"#;
    let out_ok = compile_source(src_ok, "lift_for_ok.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        out_ok.report.context_eliminated,
        "expected Zero-Context fusion for for-of local/member targets and branch uninitialized let:\n{}",
        out_ok.code
    );
    assert!(
        !out_ok.code.contains("\t};"),
        "lifted for-of block statements ending in `}}` must not emit trailing `;`:\n{}",
        out_ok.code
    );

    let src_bad_c_mem = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/for-bad-c", (c) => {
  for ((c as any).k of ["a"]) {
    console.log("x");
  }
  return c.text("x");
});
export default app;
"#;
    let out_bad_c_mem =
        compile_source(src_bad_c_mem, "lift_for_bad_c.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        !out_bad_c_mem.report.context_eliminated,
        "`for (c.k of ...)` must fall back:\n{}",
        out_bad_c_mem.code
    );

    let src_bad_call_mem = r#"
import { Hono } from "hono";
declare function getBox(ctx: unknown): { k: string };
const app = new Hono();
app.get("/for-bad-call", (c) => {
  for (getBox(c).k of ["a"]) {
    console.log("x");
  }
  return c.text("x");
});
export default app;
"#;
    let out_bad_call_mem =
        compile_source(src_bad_call_mem, "lift_for_bad_call.ts", &CompileOptions::default())
            .expect("compile_source should succeed");
    assert!(
        !out_bad_call_mem.report.context_eliminated,
        "`for (getBox(c).k of ...)` must fall back:\n{}",
        out_bad_call_mem.code
    );
}
