use pyris_compiler::{compile_source, CompileOptions};

#[test]
fn zvalidator_header_exact_8_properties_inlines_and_9_uses_helper() {
    let src8 = r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const app = new Hono();
app.get(
  "/h8",
  zValidator(
    "header",
    z.object({
      "X-H1": z.string(),
      "X-H2": z.string(),
      "X-H3": z.string(),
      "X-H4": z.string(),
      "X-H5": z.string(),
      "X-H6": z.string(),
      "X-H7": z.string(),
      "X-H8": z.string(),
    })
  ),
  (c) => c.json(c.req.valid("header"))
);
export default app;
"#;
    let out8 = compile_source(src8, "h8.ts", &CompileOptions::default()).expect("compile h8");
    assert!(out8.report.context_eliminated, "expected Zero-Context:\n{}", out8.code);
    assert!(
        out8.code.contains("request.headers.get(\"x-h8\")"),
        "expected exact 8-property inline header schema to inline direct headers.get:\n{}",
        out8.code
    );
    assert!(
        !out8.code.contains("__pyris_zval_hdr("),
        "expected 8-property inline header schema not to use __pyris_zval_hdr:\n{}",
        out8.code
    );

    let src9 = r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const app = new Hono();
app.get(
  "/h9",
  zValidator(
    "header",
    z.object({
      "X-H1": z.string(),
      "X-H2": z.string(),
      "X-H3": z.string(),
      "X-H4": z.string(),
      "X-H5": z.string(),
      "X-H6": z.string(),
      "X-H7": z.string(),
      "X-H8": z.string(),
      "X-H9": z.string(),
    })
  ),
  (c) => c.json(c.req.valid("header"))
);
export default app;
"#;
    let out9 = compile_source(src9, "h9.ts", &CompileOptions::default()).expect("compile h9");
    assert!(out9.report.context_eliminated, "expected Zero-Context:\n{}", out9.code);
    assert!(
        out9.code.contains("__pyris_zval_hdr("),
        "expected 9-property header schema to use __pyris_zval_hdr:\n{}",
        out9.code
    );
}

#[test]
fn zvalidator_hook_raw_response_with_outer_mw_falls_back_safely() {
    let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const app = new Hono();
app.use("*", poweredBy({ serverName: "Pyris" }));
app.post(
  "/raw-hook",
  zValidator("json", z.object({ a: z.string() }), (result, c) => {
    if (!result.success) {
      const r = new Response("err", { status: 400 });
      return r;
    }
  }),
  (c) => c.json(c.req.valid("json"))
);
export default app;
"#;
    let out = compile_source(src, "raw_hook.ts", &CompileOptions::default()).expect("compile raw_hook");
    assert!(
        !out.report.context_eliminated && out.code.contains("__pyris_compose"),
        "expected safe compose fallback when hook returns RedirectDynamic under outer middleware:\n{}",
        out.code
    );
}

#[test]
fn dispatch_guards_mount_strip_ip_deny_only_and_some_branches() {
    // 1. mount() middleware on "/sub/*" runs with strip_len = 4
    let mount_src = r#"
import { Hono } from "hono";
import { mount } from "hono/mount";
const ext = (req: Request) => new Response(new URL(req.url).pathname);
const app = new Hono();
app.use("/sub/*", mount(ext));
app.get("/sub/child", (c) => c.text("child"));
export default app;
"#;
    let out_mount = compile_source(mount_src, "mount.ts", &CompileOptions::default()).expect("compile mount");
    assert!(out_mount.report.context_eliminated, "expected Zero-Context mount:\n{}", out_mount.code);
    assert!(
        out_mount.code.contains("__pyris_mount_req(request, __url, __pathStart, __queryStart, pathname, 4)"),
        "expected mount '/sub' guard to pass strip_len=4 to __pyris_mount_req:\n{}",
        out_mount.code
    );

    // 2. ipRestriction with denyList only (no allowList) must NOT emit allowList rejection
    let ip_src = r#"
import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";

const app = new Hono();
app.use(
  "/ip/*",
  ipRestriction((c) => ({ remote: { address: c.req.header("x-real-ip") ?? "" } }), {
    denyList: ["10.0.0.1"],
  })
);
app.get("/ip/ok", (c) => c.text("allowed"));
export default app;
"#;
    let out_ip = compile_source(ip_src, "ip_deny.ts", &CompileOptions::default()).expect("compile ip");
    assert!(out_ip.report.context_eliminated, "expected Zero-Context ipRestriction:\n{}", out_ip.code);
    assert!(
        out_ip.code.contains("167772161"),
        "expected precompiled denyList IPv4 u32 (10.0.0.1 == 167772161) in output:\n{}",
        out_ip.code
    );
    // Deny-list only (no allowList) must emit invalid-IP + denyList checks only (2 per site = 4 total, no allowList negation)
    let forbidden_count = out_ip.code.matches("Forbidden").count();
    assert_eq!(
        forbidden_count, 4,
        "expected exactly 4 Forbidden checks (invalid + denyList on route & 404), got {forbidden_count}:\n{}",
        out_ip.code
    );
    assert!(
        !out_ip.code.contains("&& !("),
        "expected no allowList negation check for denyList-only ipRestriction:\n{}",
        out_ip.code
    );

    // 3. some() with 2 branches vs 1 branch
    let some2_src = r#"
import { Hono } from "hono";
import { some } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";

const app = new Hono();
app.use(
  "/s2/*",
  some(
    bearerAuth({ token: "tok123" }),
    basicAuth({ username: "admin", password: "secret" })
  )
);
app.get("/s2/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_s2 = compile_source(some2_src, "some2.ts", &CompileOptions::default()).expect("compile some2");
    assert!(out_s2.report.context_eliminated, "expected Zero-Context some(2):\n{}", out_s2.code);
    assert!(
        out_s2.code.contains("tok123") && out_s2.code.contains("Basic"),
        "expected both bearer and basic branches in some(2):\n{}",
        out_s2.code
    );
    // In 2-branch some(), branch 0 uses `break __pyris_some_...` (is_last=false)
    // and branch 1 is the final branch returning 401 Unauthorized (is_last=true).
    assert!(
        out_s2.code.contains("if (request.headers.get(\"authorization\") === \"Bearer tok123\") break __pyris_some_")
            && out_s2.code.contains("return new Response(\"Unauthorized\""),
        "expected branch 0 break-on-match and branch 1 Unauthorized return in some(2):\n{}",
        out_s2.code
    );

    let some1_src = r#"
import { Hono } from "hono";
import { some } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
app.use("/s1/*", some(bearerAuth({ token: "only1" })));
app.get("/s1/ok", (c) => c.text("ok"));
export default app;
"#;
    let out_s1 = compile_source(some1_src, "some1.ts", &CompileOptions::default()).expect("compile some1");
    assert!(out_s1.report.context_eliminated, "expected Zero-Context some(1):\n{}", out_s1.code);
    assert!(
        out_s1.code.contains("only1")
            && !out_s1.code.contains("__pyris_some_")
            && out_s1.code.contains("return new Response(\"Unauthorized\""),
        "expected 1-branch some() to omit labeled block wrapper and emit direct 401 guard:\n{}",
        out_s1.code
    );
}
