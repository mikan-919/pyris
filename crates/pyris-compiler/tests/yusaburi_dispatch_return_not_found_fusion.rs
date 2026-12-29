use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn dispatch_return_dynamic_status_head_aware_emits_head_branch_only_when_body_differs() {
    // Dynamic status on GET with a body (c.text) must emit `__isHead ? new Response(null, ...) : new Response(...)`.
    let text_src = r#"
import { Hono } from "hono";

const app = new Hono();
app.get("/dyn-status", (c) => {
  const st = Number(c.req.query("s") || 200);
  return c.text("payload", st as any);
});
export default app;
"#;
    let text_res = compile_source(text_src, "app.ts", &CompileOptions::default())
        .expect("compile dynamic status text");
    assert!(
        !text_res.code.contains("__PyrisContext"),
        "expected zero-context dynamic status text:\n{}",
        text_res.code
    );
    assert!(
        text_res.code.contains("return __isHead ? new Response(null, { status: st }) : new Response(\"payload\", { status: st });"),
        "expected __isHead ternary for dynamic-status GET body:\n{}",
        text_res.code
    );

    // Dynamic status redirect has identical GET and HEAD expressions (body is already null), so no __isHead ternary is needed.
    let redir_src = r#"
import { Hono } from "hono";

const app = new Hono();
app.get("/dyn-redir", (c) => {
  const st = Number(c.req.query("s") || 302);
  return c.redirect("/target", st as any);
});
export default app;
"#;
    let redir_res = compile_source(redir_src, "app.ts", &CompileOptions::default())
        .expect("compile dynamic status redirect");
    assert!(
        !redir_res.code.contains("__PyrisContext"),
        "expected zero-context dynamic status redirect:\n{}",
        redir_res.code
    );
    assert!(
        redir_res.code.contains("return new Response(null, { status: st, headers: { location: \"/target\" } });"),
        "expected direct return without redundant __isHead ternary for dynamic-status redirect:\n{}",
        redir_res.code
    );
    assert!(
        !redir_res.code.contains("return __isHead ?"),
        "redirect with identical GET/HEAD expr must not emit return __isHead ternary:\n{}",
        redir_res.code
    );
}

#[test]
fn dispatch_return_language_detector_comp_js_requires_both_ignore_case_and_uppercase() {
    // 1) ignoreCase: true + all-lowercase supportedLanguages -> comp_js MUST be `null`.
    let lower_src = r#"
import { Hono } from "hono";
import { languageDetector } from "hono/language";

const app = new Hono();
app.use("*", languageDetector({
  supportedLanguages: ["en", "ja"],
  fallbackLanguage: "en",
  ignoreCase: true,
}));
app.get("/lang", (c) => c.text(c.get("language")));
export default app;
"#;
    let lower_res = compile_source(lower_src, "app.ts", &CompileOptions::default())
        .expect("compile lowercase languageDetector");
    assert!(
        !lower_res.code.contains("__PyrisContext"),
        "expected zero-context languageDetector:\n{}",
        lower_res.code
    );
    assert!(
        lower_res.code.contains("[\"en\", \"ja\"], null, true"),
        "all-lowercase supportedLanguages with ignoreCase=true must emit comp_js=null:\n{}",
        lower_res.code
    );

    // 2) ignoreCase: false + mixed-case supportedLanguages -> comp_js MUST be `null`.
    let sensitive_src = r#"
import { Hono } from "hono";
import { languageDetector } from "hono/language";

const app = new Hono();
app.use("*", languageDetector({
  supportedLanguages: ["en-US", "ja-JP"],
  fallbackLanguage: "en-US",
  ignoreCase: false,
}));
app.get("/lang", (c) => c.text(c.get("language")));
export default app;
"#;
    let sensitive_res = compile_source(sensitive_src, "app.ts", &CompileOptions::default())
        .expect("compile case-sensitive languageDetector");
    assert!(
        sensitive_res.code.contains("[\"en-US\", \"ja-JP\"], null, false"),
        "mixed-case supportedLanguages with ignoreCase=false must emit comp_js=null:\n{}",
        sensitive_res.code
    );

    // 3) ignoreCase: true + mixed-case supportedLanguages -> comp_js MUST be lowercased array.
    let insensitive_src = sensitive_src.replace("ignoreCase: false", "ignoreCase: true");
    let insensitive_res = compile_source(&insensitive_src, "app.ts", &CompileOptions::default())
        .expect("compile case-insensitive mixed-case languageDetector");
    assert!(
        insensitive_res
            .code
            .contains("[\"en-US\", \"ja-JP\"], [\"en-us\", \"ja-jp\"], true"),
        "mixed-case supportedLanguages with ignoreCase=true must emit lowercased comp_js:\n{}",
        insensitive_res.code
    );
}

#[test]
fn dispatch_return_dyn_header_undefined_or_void0_emits_header_delete() {
    let src = r#"
import { Hono } from "hono";

const app = new Hono();
app.get("/del-undef", (c) => {
  const k = c.req.query("k") || "x-default";
  c.header(k, "1");
  c.header("x-secret", undefined);
  c.header("x-legacy", void 0);
  return c.text("ok");
});
export default app;
"#;
    let res = compile_source(src, "app.ts", &CompileOptions::default())
        .expect("compile dynamic header deletion");
    assert!(
        !res.code.contains("__PyrisContext"),
        "expected zero-context header deletion route:\n{}",
        res.code
    );
    assert!(
        res.code.contains("__r.headers.delete(\"x-secret\");"),
        "c.header(k, undefined) must emit __r.headers.delete:\n{}",
        res.code
    );
    assert!(
        res.code.contains("__r.headers.delete(\"x-legacy\");"),
        "c.header(k, void 0) must emit __r.headers.delete:\n{}",
        res.code
    );
    assert!(
        !res.code.contains("__r.headers.set(\"x-secret\"")
            && !res.code.contains("__r.headers.set(\"x-legacy\""),
        "compile-time undefined/void 0 header deletion must NOT emit runtime __hv set/else branch:\n{}",
        res.code
    );
}

#[test]
fn dispatch_not_found_basic_auth_var_naming_distinguishes_first_and_chained_guards() {
    // Two nested prefix scopes (`/api/*` + `/api/admin/*`) enter `emit_nested_404_level` -> `emit_sync_404_guards`.
    let src = r#"
import { Hono } from "hono";
import { basicAuth } from "hono/basic-auth";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("/api/*", poweredBy());
app.use("/api/admin/*", basicAuth({ username: "u1", password: "p1" }));
app.get("/api/admin/ok", (c) => c.text("ok"));
export default app;
"#;
    let res = compile_source(src, "app.ts", &CompileOptions::default())
        .expect("compile nested prefix-scoped basicAuth on 404 path");
    assert!(
        !res.code.contains("__PyrisContext"),
        "expected zero-context nested prefix basicAuth:\n{}",
        res.code
    );
    // In `emit_sync_404_guards`, bi == 0 must bind `__ba1` directly (never `__ba1_0`).
    let nf_tail = res
        .code
        .split("if (pathname === \"/api/admin/ok\")")
        .nth(1)
        .expect("expected /api/admin/ok route before 404 path");
    assert!(
        nf_tail.contains("const __ba1 = request.headers.get(\"authorization\");"),
        "nested prefix 404 basicAuth guard (bi == 0) must bind __ba1:\n{}",
        nf_tail
    );
    assert!(
        !nf_tail.contains("__ba1_0"),
        "nested prefix 404 basicAuth guard (bi == 0) must not use _0 suffix:\n{}",
        nf_tail
    );
}
