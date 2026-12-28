//! Targeted boundary tests driven by `@yusaburi` surgical micro-mutation auditing
//! for `codegen/middleware_combine.rs` and `codegen/define_handler.rs`.

use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn combine_except_mixed_array_multi_guard_every_and_dynamic_path_emit_all_branches() {
    let src = r#"
import { Hono } from 'hono'
import { except, every } from 'hono/combine'
import { bearerAuth } from 'hono/bearer-auth'
import { basicAuth } from 'hono/basic-auth'

const app = new Hono()

// Mixed [string, predicate] condition array (kills mut-006: parts.len() == 1)
app.use(
  '/mixed/*',
  except(
    ['/mixed/open', (c) => c.req.header('x-bypass') === '1'],
    bearerAuth({ token: 'mixed-tok' }),
  ),
)
app.get('/mixed/open', (c) => c.text('open'))
app.get('/mixed/secret', (c) => c.text('secret'))

// Multi-guard except (kills mut-008: guards.len() == 1)
app.use(
  '/multi/*',
  except(
    (c) => c.req.header('x-skip') === 'yes',
    bearerAuth({ token: 'multi-tok' }),
    basicAuth({ username: 'admin', password: 'pw' }),
  ),
)
app.get('/multi/data', (c) => c.text('multi'))

// Nested every(g1, g2) inside except (kills mut-012: inner.len() == 1)
app.use(
  '/nested/*',
  except(
    (c) => c.req.header('x-nested-skip') === '1',
    every(
      bearerAuth({ token: 'ev-tok' }),
      basicAuth({ username: 'evuser', password: 'evpw' }),
    ),
  ),
)
app.get('/nested/item', (c) => c.text('nested'))

// Dynamic route overlapping string-path except (kills mut-015: norm == "*")
app.use('/dyn/*', except('/dyn/public/*', bearerAuth({ token: 'dyn-tok' })))
app.get('/dyn/:section/:id', (c) => c.text(c.req.param('section')))

export default app
"#;

    let out = compile_source(src, "app.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        !out.code.contains("__PyrisContext"),
        "expected Zero-Context fusion:\n{}",
        out.code
    );
    // mut-006: both static path and header predicate must be emitted
    assert!(out.code.contains("/mixed/open"), "missing /mixed/open in:\n{}", out.code);
    assert!(out.code.contains("x-bypass"), "missing x-bypass in:\n{}", out.code);
    // mut-008: both bearerAuth and basicAuth must be emitted for multi-guard except
    assert!(out.code.contains("multi-tok"), "missing multi-tok in:\n{}", out.code);
    assert!(out.code.contains("YWRtaW46cHc="), "missing Basic auth creds for multi-guard except in:\n{}", out.code);
    // mut-012: both guards inside nested every(...) must be emitted
    assert!(out.code.contains("ev-tok"), "missing ev-tok in:\n{}", out.code);
    assert!(out.code.contains("ZXZ1c2VyOmV2cHc="), "missing basic creds for nested every in:\n{}", out.code);
    // mut-015: dynamic overlap must check /dyn/public rather than unconditionally bypassing
    assert!(out.code.contains("/dyn/public"), "missing /dyn/public path guard in:\n{}", out.code);
}

#[test]
fn combine_empty_every_and_async_except_predicate_fall_back_safely() {
    // mut-016: empty every() must not be silently dropped by unwrap_combine_exprs
    let src_empty_every = r#"
import { Hono } from 'hono'
import { every } from 'hono/combine'

const app = new Hono()
app.use('/empty/*', every())
app.get('/empty/ok', (c) => c.text('ok'))

export default app
"#;
    let out_empty = compile_source(src_empty_every, "app.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        out_empty.code.contains("__PyrisContext"),
        "empty every() must fall back safely instead of silently disappearing:\n{}",
        out_empty.code
    );

    // mut-018: async predicate arrow in except() must not fuse as a sync predicate
    let src_async_pred = r#"
import { Hono } from 'hono'
import { except } from 'hono/combine'
import { bearerAuth } from 'hono/bearer-auth'

const app = new Hono()
app.use('/async/*', except(async (c) => c.req.header('x-ok') === '1', bearerAuth({ token: 't' })))
app.get('/async/ok', (c) => c.text('ok'))

export default app
"#;
    let out_async = compile_source(src_async_pred, "app.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        out_async.code.contains("__PyrisContext"),
        "async predicate in except() must fall back safely:\n{}",
        out_async.code
    );
}

#[test]
fn define_handler_form2_fn_only_skips_schema_fail_array_and_onerror_rewrites_only_dh_resp() {
    // mut-001: fn-only Form 2 route (no Standard Schema input targets) must not emit __dh_fail
    let src_fn_only = r#"
import { Hono } from 'hono'
import { defineHandler } from 'hono/handler'

const app = new Hono()
app.get(
  '/fn-only',
  defineHandler({
    query: (v) => ({ q: String(v.q ?? '') }),
  })((c, { query }) => c.json({ q: query.q })),
)

export default app
"#;
    let out_fn = compile_source(src_fn_only, "app.ts", &CompileOptions::default()).expect("compile failed");
    assert!(!out_fn.code.contains("__PyrisContext"), "expected Zero-Context:\n{}", out_fn.code);
    assert!(
        !out_fn.code.contains("__dh_fail"),
        "fn-only Form 2 should not emit __dh_fail schema error accumulator:\n{}",
        out_fn.code
    );

    // mut-009: mark_dh_resp_throw_on_error must only append throw_arg to __pyris_dh_resp(...);
    // and must NOT corrupt unrelated preamble statements ending with `);`
    let src_on_error = r#"
import { Hono } from 'hono'
import { defineHandler } from 'hono/handler'
import { z } from 'zod'

const respSchema = z.object({ val: z.string() })
const app = new Hono()
app.onError((err, c) => c.text('err:' + err.message, 500))
app.get(
  '/resp',
  defineHandler({ response: respSchema })((c) => {
    const label = String(c.req.query('n') ?? 'ok')
    return { val: label }
  }),
)

export default app
"#;
    let out_err = compile_source(src_on_error, "app.ts", &CompileOptions::default()).expect("compile failed");
    assert!(!out_err.code.contains("__PyrisContext"), "expected Zero-Context:\n{}", out_err.code);
    assert!(
        out_err.code.contains("__pyris_dh_resp((respSchema),") && out_err.code.contains(", 1);"),
        "expected __pyris_dh_resp(..., 1); in:\n{}",
        out_err.code
    );
    assert!(
        !out_err.code.contains("String(") || !out_err.code.contains(", 1); const __dh_r"),
        "unrelated preamble statement ending with `);` must not have `, 1` appended:\n{}",
        out_err.code
    );
    assert!(
        !out_err.code.contains("?? 'ok', 1)") && !out_err.code.contains("?? \"ok\", 1)"),
        "String(...) preamble call was corrupted by mark_dh_resp_throw_on_error:\n{}",
        out_err.code
    );
}
