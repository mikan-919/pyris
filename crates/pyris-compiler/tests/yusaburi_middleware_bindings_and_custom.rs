//! Targeted seismic mutation-killing tests for `codegen/middleware_bindings.rs`
//! and `codegen/middleware_custom.rs` (discovered via `@yusaburi`).

use pyris_compiler::{CompileOptions, compile_source};

fn compile(src: &str) -> pyris_compiler::CompileOutput {
    compile_source(src, "app.ts", &CompileOptions::default()).expect("compile_source should succeed")
}

/// Kills `mut-001` (`i > 0` -> `i >= 0` in `camel_to_kebab`) and `mut-023`
/// (`bytes.get(i + 1)` -> `bytes.get(i + 0)` for acronym followed by lowercase).
#[test]
fn secure_headers_csp_camel_to_kebab_leading_upper_and_acronym() {
    let out = compile(
        r#"
        import { Hono } from "hono";
        import { secureHeaders } from "hono/secure-headers";

        const app = new Hono();
        app.use("*", secureHeaders({
            contentSecurityPolicy: {
                DefaultSrc: ["'self'"],
                XMLHttp: ["https://api.example.com"],
            },
        }));
        app.get("/csp", (c) => c.text("ok"));
        export default app;
        "#,
    );
    assert!(
        !out.code.contains("__PyrisContext"),
        "secureHeaders with CSP should be Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("default-src 'self'"),
        "leading uppercase directive must convert to default-src:\n{}",
        out.code
    );
    assert!(
        out.code.contains("xml-http https://api.example.com"),
        "acronym before lowercase must split as xml-http:\n{}",
        out.code
    );
}

/// Kills `mut-003` (`chunk.len() > 1` -> `>= 1` in `base64_encode`, triggered when
/// `username:password` length mod 3 == 1, e.g. `"a:bc"` length 4).
#[test]
fn basic_auth_base64_encode_mod3_eq_1_padding() {
    let out = compile(
        r#"
        import { Hono } from "hono";
        import { basicAuth } from "hono/basic-auth";

        const app = new Hono();
        app.use("/admin/*", basicAuth({ username: "a", password: "bc" }));
        app.get("/admin/ok", (c) => c.text("ok"));
        export default app;
        "#,
    );
    assert!(
        !out.code.contains("__PyrisContext"),
        "basicAuth with 4-byte cred should be Zero-Context:\n{}",
        out.code
    );
    // base64("a:bc") == "YTpiYw=="
    assert!(
        out.code.contains("YTpiYw=="),
        "expected exact base64 encoding YTpiYw== for a:bc:\n{}",
        out.code
    );
}

/// Kills `mut-005` (`n.value <= (u64::MAX as f64)` -> `<`), `mut-013` (template literal
/// with 0 expressions in `resolve_const_str`).
#[test]
fn const_template_literal_and_u64_max_boundary() {
    let out = compile(
        r#"
        import { Hono } from "hono";
        import { bearerAuth } from "hono/bearer-auth";
        import { bodyLimit } from "hono/body-limit";

        const SECRET = `tpl-secret-42`;
        const MAX_B = 18446744073709551616;
        const app = new Hono();
        app.use("/a", bearerAuth({ token: SECRET }));
        app.post("/b", bodyLimit({ maxSize: MAX_B }), (c) => c.text("ok"));
        app.get("/a", (c) => c.text("ok"));
        export default app;
        "#,
    );
    assert!(
        !out.code.contains("__PyrisContext"),
        "const template literal and u64::MAX f64 boundary should stay Zero-Context:\n{}",
        out.code
    );
    assert!(
        out.code.contains("tpl-secret-42"),
        "const template literal must fold into bearerAuth:\n{}",
        out.code
    );
}

/// Kills `mut-009` (`is_ident_char`), `mut-017` (`prev_ok` substring suffix guard),
/// and `mut-021` (`MUT_METHODS` `return true` -> `return false`).
#[test]
fn const_str_array_mutation_eviction_and_suffix_isolation() {
    // 1) Directly mutated array must be evicted -> fallback
    let mutated = compile(
        r#"
        import { Hono } from "hono";
        import { bearerAuth } from "hono/bearer-auth";

        const TOKENS = ["tok-1"];
        const app = new Hono();
        app.use("/sec", bearerAuth({ token: TOKENS }));
        app.get("/sec", (c) => {
            TOKENS.push("tok-2");
            return c.text("ok");
        });
        export default app;
        "#,
    );
    assert!(
        mutated.code.contains("__PyrisContext"),
        "mutated const array via .push() must safely fall back:\n{}",
        mutated.code
    );

    // 2) Suffix collision (`OTHER_TOKENS.push(...)`) must NOT evict `TOKENS`
    let isolated = compile(
        r#"
        import { Hono } from "hono";
        import { bearerAuth } from "hono/bearer-auth";

        const TOKENS = ["tok-1", "tok-2"];
        const OTHER_TOKENS: string[] = [];
        const app = new Hono();
        app.use("/sec", bearerAuth({ token: TOKENS }));
        app.get("/sec", (c) => {
            OTHER_TOKENS.push("x");
            return c.text("ok");
        });
        export default app;
        "#,
    );
    assert!(
        !isolated.code.contains("__PyrisContext"),
        "mutating OTHER_TOKENS must not falsely evict TOKENS:\n{}",
        isolated.code
    );
    assert!(
        isolated.code.contains("tok-1") && isolated.code.contains("tok-2"),
        "TOKENS must still fold into Zero-Context bearerAuth:\n{}",
        isolated.code
    );
}

/// Kills `mut-008` (`ssgParams` arity `!= 1` -> `== 1`) and `mut-018`
/// (`!arrow.params.items.is_empty() || arrow.params.rest.is_some()` -> `&&`).
#[test]
fn ssg_params_zero_context_and_context_arg_fallback() {
    let static_ssg = compile(
        r#"
        import { Hono } from "hono";
        import { ssgParams } from "hono/ssg";

        const app = new Hono();
        app.get("/posts/:id", ssgParams([{ id: "1" }, { id: "2" }]), (c) => c.text(c.req.param("id")));
        export default app;
        "#,
    );
    assert!(
        !static_ssg.code.contains("__PyrisContext"),
        "static ssgParams should compile to Zero-Context:\n{}",
        static_ssg.code
    );
    assert!(
        !static_ssg.code.contains("hono/ssg"),
        "hono/ssg import should be pruned:\n{}",
        static_ssg.code
    );

    let ctx_ssg = compile(
        r#"
        import { Hono } from "hono";
        import { ssgParams } from "hono/ssg";

        const app = new Hono();
        app.get("/posts/:id", ssgParams((c) => [{ id: c.req.header("x-id") || "1" }]), (c) => c.text(c.req.param("id")));
        export default app;
        "#,
    );
    assert!(
        ctx_ssg.code.contains("__PyrisContext"),
        "context-dependent ssgParams((c) => ...) must safely fall back:\n{}",
        ctx_ssg.code
    );
}

/// Kills `mut-004` (`expr_cannot_be_response` `v == id`), `mut-010` (`new Response` vs
/// `new CustomObj`), `mut-020` (`!c_name.is_empty() && obj == c_name`), and `mut-024`
/// (`params.rest.is_some() || params.items.len() > 2`).
#[test]
fn hono_validator_response_detection_and_arity_boundaries() {
    // 1) Direct `new Response(...)` + `return value` must stay Zero-Context
    let ok_val = compile(
        r#"
        import { Hono } from "hono";
        import { validator } from "hono/validator";

        const app = new Hono();
        app.get(
            "/q",
            validator("query", (value, c) => {
                if (!value.id) return new Response("missing", { status: 400 });
                return value;
            }),
            (c) => c.json(c.req.valid("query"))
        );
        export default app;
        "#,
    );
    assert!(
        !ok_val.code.contains("__PyrisContext"),
        "validator returning new Response and value must be Zero-Context:\n{}",
        ok_val.code
    );

    // 2) Returning non-Response `new URL(...)` or non-c helper `helper.json(...)`
    // in a 1-arg validator must NOT be misclassified as a direct Response return
    let non_res = compile(
        r#"
        import { Hono } from "hono";
        import { validator } from "hono/validator";

        const helper = { json: (x: unknown) => ({ wrapped: x }) };
        const app = new Hono();
        app.get(
            "/h",
            validator("query", (value) => {
                if (value.a) return helper.json(value);
                if (value.b) return new Date();
                return value;
            }),
            (c) => c.json(c.req.valid("query"))
        );
        export default app;
        "#,
    );
    assert!(
        non_res.code.contains("__PyrisContext"),
        "validator returning helper.json(...) / new Date() must safely fall back:\n{}",
        non_res.code
    );

    // 3) 3-parameter validator `(value, c, extra)` must fall back (`params.items.len() > 2`)
    let three_args = compile(
        r#"
        import { Hono } from "hono";
        import { validator } from "hono/validator";

        const app = new Hono();
        app.get(
            "/arity",
            validator("query", (value, c, extra) => value),
            (c) => c.json(c.req.valid("query"))
        );
        export default app;
        "#,
    );
    assert!(
        three_args.code.contains("__PyrisContext"),
        "3-arg validator must safely fall back:\n{}",
        three_args.code
    );
}

/// Kills `mut-016` (`expr_mentions_ident` `CallExpression` `||` -> `&&`) and
/// `mut-022` (`parse_custom_post_stmt` `vd.kind != Const || declarations.len() != 1`).
#[test]
fn custom_post_middleware_next_in_call_arg_and_let_decl_fallback() {
    // 1) `next` passed as a call argument in post-next const init must fall back
    let next_arg = compile(
        r#"
        import { Hono } from "hono";

        function inspect(fn: unknown) { return String(typeof fn); }
        const app = new Hono();
        app.use("*", async (c, next) => {
            await next();
            const tag = inspect(next);
            c.header("x-tag", tag);
        });
        app.get("/p", (c) => c.text("ok"));
        export default app;
        "#,
    );
    assert!(
        next_arg.code.contains("__PyrisContext"),
        "post-next const calling inspect(next) must safely fall back:\n{}",
        next_arg.code
    );

    // 2) `let` declaration in post-next block must fall back (only `const` single-decl is fused)
    let let_decl = compile(
        r#"
        import { Hono } from "hono";

        const app = new Hono();
        app.use("*", async (c, next) => {
            await next();
            let v = "1";
            v = "2";
            c.header("x-v", v);
        });
        app.get("/p", (c) => c.text("ok"));
        export default app;
        "#,
    );
    assert!(
        let_decl.code.contains("__PyrisContext"),
        "post-next mutable let declaration must safely fall back:\n{}",
        let_decl.code
    );
}
