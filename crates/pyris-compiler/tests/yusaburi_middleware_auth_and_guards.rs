//! Targeted boundary tests driven by `@yusaburi` surgical micro-mutation auditing
//! for `codegen/middleware_auth.rs` and `codegen/dispatch_guards.rs`.

use pyris_compiler::{CompileOptions, compile_source};

#[test]
fn basic_auth_on_auth_success_param_count_and_c_set_boundaries() {
    // 2 params + c.set('user', username) -> MUST fuse Zero-Context
    let ok_src = r#"
import { Hono } from 'hono'
import { basicAuth } from 'hono/basic-auth'

const app = new Hono()
app.use(
  '/ok/*',
  basicAuth({
    verifyUser: (username, password) => username === 'alice' && password === 'secret',
    onAuthSuccess: (c, username) => {
      c.set('user', username)
    },
  }),
)
app.get('/ok/me', (c) => c.text(c.get('user')))

export default app
"#;
    let ok_out = compile_source(ok_src, "ok.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        !ok_out.code.contains("__PyrisContext"),
        "2-param onAuthSuccess with c.set must stay Zero-Context:\n{}",
        ok_out.code
    );
    assert!(
        ok_out.code.contains("new Response("),
        "expected fused response:\n{}",
        ok_out.code
    );

    // 3 params -> MUST fallback (kills arrow.params.items.len() > 2 && rest.is_some())
    let three_params_src = r#"
import { Hono } from 'hono'
import { basicAuth } from 'hono/basic-auth'

const app = new Hono()
app.use(
  '/three/*',
  basicAuth({
    verifyUser: (username, password) => username === 'alice' && password === 'secret',
    onAuthSuccess: (c, username, extra) => {
      c.set('user', username)
    },
  }),
)
app.get('/three/me', (c) => c.text('ok'))

export default app
"#;
    let three_out = compile_source(three_params_src, "three.ts", &CompileOptions::default())
        .expect("compile failed");
    assert!(
        three_out.code.contains("__PyrisContext"),
        "3-param onAuthSuccess must fall back to __PyrisContext:\n{}",
        three_out.code
    );

    // Rest params -> MUST fallback
    let rest_params_src = r#"
import { Hono } from 'hono'
import { basicAuth } from 'hono/basic-auth'

const app = new Hono()
app.use(
  '/rest/*',
  basicAuth({
    verifyUser: (username, password) => username === 'alice' && password === 'secret',
    onAuthSuccess: (...args) => {
      console.log(args)
    },
  }),
)
app.get('/rest/me', (c) => c.text('ok'))

export default app
"#;
    let rest_out = compile_source(rest_params_src, "rest.ts", &CompileOptions::default())
        .expect("compile failed");
    assert!(
        rest_out.code.contains("__PyrisContext"),
        "rest-param onAuthSuccess must fall back to __PyrisContext:\n{}",
        rest_out.code
    );

    // Non-`set` method on `c` (e.g., `c.header`) -> MUST NOT fuse as `c.set`
    let wrong_method_src = r#"
import { Hono } from 'hono'
import { basicAuth } from 'hono/basic-auth'

const app = new Hono()
app.use(
  '/hdr/*',
  basicAuth({
    verifyUser: (username, password) => username === 'alice' && password === 'secret',
    onAuthSuccess: (c, username) => {
      c.header('x-user', username)
    },
  }),
)
app.get('/hdr/me', (c) => c.text('ok'))

export default app
"#;
    let wrong_method_out =
        compile_source(wrong_method_src, "hdr.ts", &CompileOptions::default())
            .expect("compile failed");
    assert!(
        wrong_method_out.code.contains("__PyrisContext"),
        "onAuthSuccess calling c.header instead of c.set must fall back:\n{}",
        wrong_method_out.code
    );
}

#[test]
fn bearer_auth_verify_token_const_decl_arity_and_nested_message_boundaries() {
    // Nested `{ message: '...' }` + `const` inside verifyToken -> MUST fuse Zero-Context
    let ok_src = r#"
import { Hono } from 'hono'
import { bearerAuth } from 'hono/bearer-auth'

const app = new Hono()
app.use(
  '/v/*',
  bearerAuth({
    noAuthenticationHeader: { message: 'Missing Bearer Header' },
    verifyToken: (token, c) => {
      const matched = token === 'tok-ok'
      if (!matched) return false
      c.set('authed', token)
      return true
    },
  }),
)
app.get('/v/data', (c) => c.text(String(c.get('authed'))))

export default app
"#;
    let ok_out = compile_source(ok_src, "ok.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        !ok_out.code.contains("__PyrisContext"),
        "verifyToken with const decl + nested message must stay Zero-Context:\n{}",
        ok_out.code
    );
    assert!(
        ok_out.code.contains("Missing Bearer Header"),
        "expected nested message string in fused output:\n{}",
        ok_out.code
    );

    // Unknown nested message key `{ detail: '...' }` -> MUST fallback
    let bad_nested_src = r#"
import { Hono } from 'hono'
import { bearerAuth } from 'hono/bearer-auth'

const app = new Hono()
app.use(
  '/bn/*',
  bearerAuth({
    token: 'tok-ok',
    noAuthenticationHeader: { detail: 'Should Not Fuse' },
  }),
)
app.get('/bn/data', (c) => c.text('ok'))

export default app
"#;
    let bad_nested_out = compile_source(bad_nested_src, "bn.ts", &CompileOptions::default())
        .expect("compile failed");
    assert!(
        bad_nested_out.code.contains("__PyrisContext"),
        "unknown nested message key must fall back:\n{}",
        bad_nested_out.code
    );

    // `let` instead of `const` inside verifyToken -> MUST fallback
    let let_src = r#"
import { Hono } from 'hono'
import { bearerAuth } from 'hono/bearer-auth'

const app = new Hono()
app.use(
  '/let/*',
  bearerAuth({
    verifyToken: (token, c) => {
      let matched = token === 'tok-ok'
      if (!matched) return false
      c.set('authed', token)
      return true
    },
  }),
)
app.get('/let/data', (c) => c.text('ok'))

export default app
"#;
    let let_out = compile_source(let_src, "let.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        let_out.code.contains("__PyrisContext"),
        "verifyToken with `let` declaration must fall back:\n{}",
        let_out.code
    );

    // >2 params in verifyToken -> MUST fallback (kills params.rest.is_some() && params.items.len() > ...)
    let arity_src = r#"
import { Hono } from 'hono'
import { bearerAuth } from 'hono/bearer-auth'

const app = new Hono()
app.use(
  '/arity/*',
  bearerAuth({
    verifyToken: (token, c, extra) => {
      const ok = token === 'tok-ok'
      if (!ok) return false
      c.set('u', extra)
      return true
    },
  }),
)
app.get('/arity/data', (c) => c.text('ok'))

export default app
"#;
    let arity_out =
        compile_source(arity_src, "arity.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        arity_out.code.contains("__PyrisContext"),
        "3-param verifyToken must fall back:\n{}",
        arity_out.code
    );
}

#[test]
fn jwk_keys_undefined_vs_dynamic_and_missing_alg_boundaries() {
    // keys: undefined + jwks_uri + alg -> MUST fuse Zero-Context
    let ok_src = r#"
import { Hono } from 'hono'
import { jwk } from 'hono/jwk'

const app = new Hono()
app.use(
  '/jwk-ok/*',
  jwk({
    keys: undefined,
    jwks_uri: 'https://example.com/.well-known/jwks.json',
    alg: ['RS256'],
  }),
)
app.get('/jwk-ok/data', (c) => c.text('ok'))

export default app
"#;
    let ok_out = compile_source(ok_src, "jwk_ok.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        !ok_out.code.contains("__PyrisContext"),
        "jwk with keys: undefined + jwks_uri + alg must stay Zero-Context:\n{}",
        ok_out.code
    );

    // keys: dynamicKeys (non-undefined identifier) -> MUST fallback
    let dyn_keys_src = r#"
import { Hono } from 'hono'
import { jwk } from 'hono/jwk'

declare const dynamicKeys: any
const app = new Hono()
app.use(
  '/jwk-dyn/*',
  jwk({
    keys: dynamicKeys,
    jwks_uri: 'https://example.com/.well-known/jwks.json',
    alg: ['RS256'],
  }),
)
app.get('/jwk-dyn/data', (c) => c.text('ok'))

export default app
"#;
    let dyn_out =
        compile_source(dyn_keys_src, "jwk_dyn.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        dyn_out.code.contains("__PyrisContext"),
        "jwk with non-undefined identifier keys must fall back:\n{}",
        dyn_out.code
    );

    // jwk missing `alg` -> MUST fallback safely without panicking
    let no_alg_src = r#"
import { Hono } from 'hono'
import { jwk } from 'hono/jwk'

const app = new Hono()
app.use(
  '/jwk-no-alg/*',
  jwk({
    jwks_uri: 'https://example.com/.well-known/jwks.json',
  } as any),
)
app.get('/jwk-no-alg/data', (c) => c.text('ok'))

export default app
"#;
    let no_alg_out =
        compile_source(no_alg_src, "jwk_no_alg.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        no_alg_out.code.contains("__PyrisContext"),
        "jwk without alg must fall back:\n{}",
        no_alg_out.code
    );
}

#[test]
fn combine_some_ip_restriction_deny_only_and_nested_some_distinct_labels() {
    // 1) some(ipRestriction(denyList-only), bearerAuth) -> must NOT emit `!()` for empty allowList
    // 2) nested some(some(...), ...) at bi == 0 -> must emit distinct labels `__pyris_some_0` & `__pyris_some_1`
    let src = r#"
import { Hono } from 'hono'
import { some } from 'hono/combine'
import { ipRestriction } from 'hono/ip-restriction'
import { bearerAuth } from 'hono/bearer-auth'
import { basicAuth } from 'hono/basic-auth'

const app = new Hono()

app.use(
  '/ip/*',
  some(
    ipRestriction((c) => c.req.header('x-forwarded-for') ?? '', {
      denyList: ['10.0.0.1'],
    }),
    bearerAuth({ token: 'tok-ip' }),
  ),
)
app.get('/ip/data', (c) => c.text('ip-ok'))

app.use(
  '/nested-some/*',
  some(
    some(
      bearerAuth({ token: 'tok-a' }),
      basicAuth({ username: 'u', password: 'p' }),
    ),
    bearerAuth({ token: 'tok-b' }),
  ),
)
app.get('/nested-some/data', (c) => c.text('nested-ok'))

export default app
"#;
    let out = compile_source(src, "some_guards.ts", &CompileOptions::default()).expect("compile failed");
    assert!(
        !out.code.contains("__PyrisContext"),
        "expected Zero-Context fusion for ipRestriction denyList-only and nested some:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("!()"),
        "denyList-only ipRestriction must not emit empty allowList negation `!()`:\n{}",
        out.code
    );
    assert!(
        out.code.contains("if (request.headers.get(\"authorization\") === \"Bearer tok-a\") break __pyris_some_0;")
            && !out.code.contains("__pyris_some_1:"),
        "nested some() at bi=0 must flatten into outer __pyris_some_0 so inner match short-circuits outer branches:\n{}",
        out.code
    );
}
