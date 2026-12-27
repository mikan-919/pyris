use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn factory_cycle5_zvalidator_form_and_custom_hook_zero_context_and_tree_shaking() {
    let src = r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const FormSchema = z.object({
  title: z.string().min(2),
});

const HookSchema = z.object({
  email: z.string(),
});

const app = new Hono();

app.post("/form", zValidator("form", FormSchema), (c) => {
  const f = c.req.valid("form");
  return c.json({ title: f.title });
});

app.post(
  "/hook",
  zValidator("json", HookSchema, (result, c) => {
    if (!result.success) {
      return c.json({ err: true, target: result.target }, 422);
    }
  }),
  (c) => c.json(c.req.valid("json")),
);

export default app;
"#;

    let out = compile_source(src, "zval_hook_form.ts", &CompileOptions::default())
        .expect("compile_source should succeed");
    assert!(
        !out.code.contains("class __PyrisContext"),
        "form & custom-hook zValidator routes should fuse 100% Zero-Context:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("@hono/zod-validator"),
        "fused zValidator import should be pruned:\n{}",
        out.code
    );
    assert!(
        out.code.contains("async function __pyris_zval_form("),
        "form helper should be emitted when zValidator('form', ...) is used:\n{}",
        out.code
    );
    assert!(
        out.code.contains("target: \"json\""),
        "custom hook should receive result.target:\n{}",
        out.code
    );

    // Tree-shaking check: app without zValidator("form", ...) must NOT emit __pyris_zval_form
    let plain_src = r#"
import { Hono } from "hono";
const app = new Hono();
app.get("/", (c) => c.text("ok"));
export default app;
"#;
    let plain_out = compile_source(plain_src, "plain.ts", &CompileOptions::default()).unwrap();
    assert!(
        !plain_out.code.contains("__pyris_zval_form"),
        "unused __pyris_zval_form helper must be tree-shaken"
    );
}
