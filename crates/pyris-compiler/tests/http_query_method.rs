use pyris_compiler::{CompileOptions, compile_source, generate_client_source};

#[test]
fn factory_cycle3_http_query_method_zero_context_and_rpc_client() {
    let src = r#"
import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const SearchSchema = z.object({
  q: z.string().min(1),
  limit: z.number().default(10),
});

const app = new Hono();
app.query("/search", zValidator("json", SearchSchema), (c) => {
  const body = c.req.valid("json");
  return c.json({ q: body.q, limit: body.limit });
});
app.query("/items/:id", (c) => c.json({ id: c.req.param("id"), method: c.req.method }));

const sub = new Hono();
sub.query("/nested", (c) => c.text("sub-query"));
app.route("/sub", sub);

export default app;
"#;

    let out = compile_source(src, "query_test.ts", &CompileOptions::default())
        .expect("compile_source should succeed for app.query()");
    assert!(
        out.diagnostics.is_empty(),
        "expected zero diagnostics for app.query(), got: {:?}",
        out.diagnostics
    );
    assert_eq!(out.app.routes.len(), 3);
    assert!(
        out.code.contains("\"QUERY\""),
        "compiled JS should dispatch HTTP QUERY method"
    );
    assert!(
        !out.code.contains("class __PyrisContext"),
        "app.query() routes should fuse to Zero-Context AOT"
    );

    let client = generate_client_source(src, "query_test.ts")
        .expect("generate_client_source should succeed for app.query()");
    assert!(
        client.code.contains("$query("),
        "RPC client should expose $query method:\n{}",
        client.code
    );
    assert!(
        client.code.contains("\"QUERY\", \"/search\""),
        "RPC client should dispatch QUERY to /search:\n{}",
        client.code
    );
    assert!(
        client.code.contains("json: { limit?: number; q: string }"),
        "RPC client should infer zValidator json input on app.query():\n{}",
        client.code
    );
}

#[test]
fn factory_cycle3_http_query_dynamic_fallback_router_supports_query() {
    let src = r#"
import { Hono } from "hono";
const app = new Hono();
const dynPath = "/dyn-query";
app.query(dynPath, (c) => c.text("dyn-ok"));
export default app;
"#;

    let out = compile_source(src, "query_dyn.ts", &CompileOptions::default())
        .expect("compile_source should succeed for dynamic app.query()");
    assert!(
        out.code.contains("\"query\""),
        "__PyrisFallbackRouter should attach app.query()"
    );
}
