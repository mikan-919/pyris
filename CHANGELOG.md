# Changelog

All notable changes to **Pyris** are documented in this file.

## [1.1.116] - 2027-01-02

### Added
- **Zero-Context AOT fusion for `hono/cache` `cache({ onCacheNotAvailable })` callbacks and top-level `const` `cacheControl`/`vary` folding (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_official.rs`, `analysis.rs`, `mod.rs`)**:
  - Extended `CacheMw` (`on_cache_not_available_expr: Option<String>`) and `hono/cache` extraction to fuse synchronous `onCacheNotAvailable(reason)` callbacks — including arrow functions, function expressions, object method shorthands (`onCacheNotAvailable(reason) { ... }`), named function identifiers, static member expressions (`reporter.warn`), and explicit `false` / `undefined` / `void 0` — while safely falling back on `async` callbacks, call expressions, generator methods, or `true`.
  - Upgraded `cacheControl` to `resolve_const_str` and `vary` to `resolve_const_str` / `resolve_const_str_array` so immutable top-level `const` strings and string arrays fold directly into Zero-Context cache directives.
  - Emitted module-init `onCacheNotAvailable` checks once per fused `cache(...)` registration in exact registration order right after handler/helper declarations (matching `hono@5.0.0` `globalThis.caches` / `globalThis.crypto?.subtle` semantics), wired helper retention in both route and 404 analysis loops plus external-const import pruning safety net, and preserved `hono/combine` `except()` compatibility and `hono/cache` / `hono/combine` import pruning.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 31 assertions covering `caches === undefined` init-time callback registration order and `caches` defined runtime caching with `const` `cacheControl`/`vary` and `except()`) in `tests/e2e/cloudflare-workers.test.ts` plus compiler integration test `cache_on_cache_not_available_fuses_and_rejects_unsafe` in `crates/pyris-compiler/tests/yusaburi_c76_codegen_mw.rs`.

## [1.1.115] - 2027-01-02

### Added
- **Zero-Context AOT fusion for `appendTrailingSlash({ skip })` callbacks (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_official.rs`, `dispatch_guards.rs`, `analysis.rs`)**:
  - Extended `TrailingSlashMw` (`skip_fn_expr: Option<String>`) and `hono/trailing-slash` extraction to fuse synchronous `skip(path)` callbacks on `appendTrailingSlash` — including arrow functions, function expressions, object method shorthands (`skip(path) { ... }`), named function identifiers, static member expressions, and explicit `undefined` / `void 0` (including `alwaysRedirect: undefined | void 0`) — while safely falling back on `async` callbacks, call expressions, generator methods, or `skip` passed to `trimTrailingSlash`.
  - Emitted `&& !(<skip_expr>)?.(pathname)` after the `GET`/`HEAD` and trailing-slash checks in `emit_trailing_slash_guard_js` (preserving Hono v5's exact short-circuit evaluation order and zero extra bytes when `skip` is omitted), wired helper retention across tree-shaking in both route and 404 loops (`analysis.rs`), propagated `has_user_call` so synchronous `skip` exceptions route cleanly to `app.onError`, and preserved `hono/combine` `except()` compatibility and `hono/trailing-slash` / `hono/combine` import pruning.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 51 assertions across arrow skip, named fn + `alwaysRedirect: true` + `app.onError`, method shorthand + `except()`, and explicit `undefined`) in `tests/e2e/hono-middleware.test.ts` plus compiler integration test `append_trailing_slash_skip_fuses_and_rejects_unsafe` in `crates/pyris-compiler/tests/yusaburi_c76_codegen_mw.rs`.

## [1.1.114] - 2027-01-02

### Quality & Testing
- **`@yusaburi` surgical micro-mutation hardening for Cycles 113–115 (`crates/pyris-compiler/tests/yusaburi_c76_codegen_mw.rs`)**:
  - Added `yusaburi_c116_kill_c113_c115_boundary_mutants` covering laminar overlapping 404 + route-chain `jwk({ keys(c) })` placeholder resolution, `jwk` `allow_anon` / empty-object bailout / callback validation boundaries, and `etag({ generateDigest })` / `languageDetector({ convertDetectedLanguage })` callback extraction edge cases (rejecting `async` `convertDetectedLanguage`, call expressions, and generator methods while fusing sync/async `generateDigest` and explicit `undefined`).
  - Raised `@yusaburi` surgical micro-mutation kill rate on `v1.1.110..HEAD` from `13/22` (`59.1%`) to **`22/22` (`100.0%` raw, `0` survived, `0` equivalent waivers)** with `438/438` strong test oracles (`0` weak, `0` hollow; `yusaburi verify --require-shake --fail-on-weak --min-score 80.0` exit `0`).

### Refactored
- **Proactive modularization of `middleware_types.rs` (`crates/pyris-compiler/src/codegen/middleware_steps.rs`, `middleware_types.rs`, `mod.rs`)**:
  - Extracted `CustomMwStep` and `CustomPostStep` (863 lines) into `crates/pyris-compiler/src/codegen/middleware_steps.rs` and re-exported them from `middleware_types.rs`, reducing `middleware_types.rs` from `2,482` lines to `1,621` lines (`-861` lines; largest non-`lib.rs` `src/` module is now `inliner.rs` at `2,185` lines, comfortably below the `2,500`-line threshold) while maintaining `@karikomi` `dead=0` symbols and `clones=0` groups across `87` modules (`71,091` SLOC).

## [1.1.113] - 2027-01-02

### Added
- **Zero-Context AOT fusion for `hono/jwk` dynamic `keys(c)` & `jwks_uri(c)` callbacks (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_auth.rs`, `inliner_mw.rs`, `dispatch_guards.rs`, `dispatch_chain.rs`, `dispatch_not_found.rs`, `analysis.rs`)**:
  - Extended `JwtAuthKind::Jwk` (`keys_cb`, `jwks_uri_cb`) and `extract_jwt_or_jwk_mw` with `rewrite_mw_callback_fn` + `rewrite_mw_callback_function` to fuse sync/async arrow functions, function expressions, and object method shorthands (`keys(c) { ... }`, `async jwks_uri(c) { ... }`) for `jwk({ keys, jwks_uri })` — supporting `c.req.header(...)`, `c.get(...)`, `c.var.*`, `c.env.*`, `allow_anon: true`, and `hono/combine` `some()` — while safely falling back on named function identifiers, generator methods, or unsupported Context APIs (`c.res.*`).
  - Added Hono v5-exact `try / catch` error parity around dynamic `keys` / `jwks_uri` evaluation + `__pyris_jwk_verify` (rethrowing plain `Error` instances with `e instanceof Error && e.constructor === Error` while converting non-`Error` / subclass throws such as `TypeError` into `401 Unauthorized` with `WWW-Authenticate`), with zero extra emitted bytes for static `jwk()` configurations.
  - Wired `JwtAuthGuard::resolve_placeholders` and `JwtAuthGuard::push_all_exprs` across route chains, 404 fallback paths, `some()` guard branches, and tree-shaking expression scanners so promoted middleware variables (`c.get`) and module-scope key-loader helpers are preserved without `__PyrisContext`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0` + real ES256 WebCrypto signatures & local `Bun.serve` JWKS endpoint, 49 assertions) in `tests/e2e/hono-middleware.test.ts` plus compiler integration tests in `crates/pyris-compiler/tests/yusaburi_c76_codegen_mw.rs`.

## [1.1.112] - 2027-01-02

### Added
- **Zero-Context AOT fusion for `languageDetector({ convertDetectedLanguage })` & `const` options (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_official.rs`, `analysis.rs`, `dispatch_return.rs`, `runtime_mw.rs`)**:
  - Extended `LanguageDetectorMw` (`convert_detected_language_expr: Option<String>`) and extracted shared `extract_method_callback_expr` / `extract_value_callback_expr` helpers in `middleware_official.rs` (shared with `etag({ generateDigest })`, keeping `@karikomi` structural clones at `0`) to fuse synchronous `convertDetectedLanguage` callbacks — arrow functions, function expressions, object method shorthands (`convertDetectedLanguage(lang) { ... }`), named function identifiers, static member expressions, and explicit `undefined` / `void 0` — while safely falling back on `async` callbacks, call expressions, or generator methods.
  - Upgraded `supportedLanguages`, `order`, `fallbackLanguage`, `lookupQueryString`, `lookupCookie`, and `lookupFromHeaderKey` in `languageDetector` to fold top-level `const` string / string-array bindings at compile time.
  - Extended `__pyris_norm_lang`, `__pyris_accept_lang`, and `__pyris_detect_lang` with optional `conv` parameter (0 extra emitted bytes when omitted) and `try/catch` throw-recovery matching `hono/language` (`language.js:32-55`) identically, plus helper retention across tree-shaking in both route and 404 loops (`analysis.rs`) and `hono/combine` `except()` skip-guard compatibility.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 43 assertions across inline arrow + `const` options + cookie cache, named helper with throw recovery + path/query/header order, method shorthand + `ignoreCase: false` + `except()`, and explicit `undefined`) in `tests/e2e/hono-middleware.test.ts` plus compiler integration tests in `crates/pyris-compiler/tests/yusaburi_c76_codegen_mw.rs`.

## [1.1.111] - 2027-01-02

### Added
- **Zero-Context AOT fusion for `etag({ generateDigest })` custom digest callbacks & `const` `retainedHeaders` (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_official.rs`, `analysis.rs`, `dispatch_inlined.rs`, `runtime_mw.rs`)**:
  - Extended `EtagMw` (`generate_digest_expr: Option<String>`) and `hono/etag` option extraction to fuse custom `generateDigest` callbacks — including sync/async arrow functions, function expressions, object method shorthands (`generateDigest(body) { ... }` / `async generateDigest(body) { ... }`), named function identifiers, static member expressions, and explicit `undefined` / `void 0` (falling back to default SHA-1) — while safely falling back on call expressions or generator methods.
  - Upgraded `etag({ retainedHeaders })` to `resolve_const_str_array` so top-level `const` string arrays (e.g. `const RETAINED = ["ETag", "X-Custom"] as const`) fold at compile time into lowercase header sets.
  - Extended `__pyris_etag(res, req, weak, retained, gen)` with optional 5th `gen` parameter (zero extra emitted bytes when omitted), 262,144-byte chunked `Uint8Array` merging matching `hono/etag/digest.js`, null/falsy digest omission of `ETag`, helper retention across tree-shaking in both route and 404 loops, compile-time SHA-1 fast-path bypass when custom `generateDigest` is active, and `hono/combine` `except()` skip-guard compatibility.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 65 assertions across SHA-256 async arrow, named sync FNV-1a + `weak` + `retainedHeaders` + `304`/`HEAD`, method shorthand + `except()`, explicit `undefined`, and null-returning generator) in `tests/e2e/hono-middleware.test.ts` plus compiler integration tests in `crates/pyris-compiler/tests/yusaburi_c76_codegen_mw.rs`.

## [1.1.110] - 2027-01-02

### Fixed
- **Disjoint 404 middleware fusion safety for global guards and dynamic pre-headers (`crates/pyris-compiler/src/codegen/analysis_404.rs`)**:
  - Fixed a P0 bug in `find_disjoint_fusable_404_mws` where `globals_pure_static` did not reject global middlewares containing `pre_dyn`, `ip_restrictions`, `some_guards`, `method_overrides`, `has_method_not_allowed`, `timeouts`, or cookie-caching `language_detectors`, which could silently omit global security guards (such as `app.use("*", ipRestriction(...))`) or dynamic CSP `NONCE` headers on 404 paths when paired with a scoped 404 middleware like `app.use("/api/*", logger())`.
  - Excluded async and user-call `ipRestriction` callbacks from sync-only disjoint 404 candidates in `find_disjoint_fusable_404_mws`.
  - Added Differential E2E regression test in `tests/e2e/hono-middleware.test.ts` verifying 100% parity with live `hono@5.0.0`.

### Quality & Testing
- **`@yusaburi` surgical micro-mutation hardening for Cycles 109–111 (`crates/pyris-compiler/tests/yusaburi_c112_callbacks.rs`, `crates/pyris-compiler/src/codegen/middleware_types.rs`)**:
  - Added targeted compiler integration and unit tests covering `ipRestriction` 2-arg/3-arg `onError` arity, `some()` allow/deny-list boundaries, `except()`, zero-route sync/async 404, custom `app.notFound`, placeholder propagation, block-body `bodyLimit` `onError`, and `secureHeaders` dynamic CSP directive formatting.
  - Raised `@yusaburi` surgical micro-mutation kill rate on `v1.1.106..HEAD` from `7/24` (`29.2%`) to `20/24` (`83.3%` raw / `100.0%` effective with 4 line-grounded equivalent mutants; `430` strong tests, `0` weak, `0` hollow; `yusaburi verify --require-shake --fail-on-weak --min-score 80.0` exit `0`).
  - Verified zero dead symbols and zero structural clones via `@karikomi` (`86 modules, 70,482 SLOC | dead=0, clones=0`) and all non-`lib.rs` `src/` modules under 2,500 lines (max: `middleware_types.rs` at `2,429` lines).

## [1.1.109] - 2027-01-02

### Added
- **Zero-Context AOT fusion for `secureHeaders` dynamic CSP directive callbacks `(c, directive) => string` (`crates/pyris-compiler/src/codegen/inliner_mw.rs`, `middleware_bindings.rs`, `middleware_official.rs`)**:
  - Extended `rewrite_mw_callback_fn_impl` with `ctx_first` support (`rewrite_sync_mw_callback_fn_ctx_first`) and `parse_csp_object` (`push_csp_item`, `CspValue::Dynamic { expr, uses_nonce, has_user_call }`) to fuse synchronous CSP directive callbacks — including `(c) => ...`, `(c, directive) => ...`, 0-arg `() => ...`, block-body arrows, and `function(c, d) { ... }` — in both `contentSecurityPolicy` and `contentSecurityPolicyReportOnly` (scalar or array directives, including mixed `NONCE` + custom callbacks), eliminating `__PyrisContext` and pruning `hono/secure-headers` and `hono/combine` imports.
  - Preserved exact `hono@5.0.0` evaluation timing and semantics: callbacks evaluate pre-`next()` into `CustomMwStep::LocalConst` (`__PYRIS_MW_csp` / `__PYRIS_MW_csp_ro`) with `directive` folded to the exact camelCase key, `null`/`undefined` coerced via `?? ""` to match `Array.prototype.join("")`, outer `c.set()` and route `c.req.param()` placeholder resolution, `custom_steps_has_user_call` propagation, `hono/combine` `except()` skip guards, 404 fusion, and safe fallback for `async` callbacks while keeping `__pyris_nonce()` tree-shaken to 0 bytes when `NONCE` is unused.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 34 assertions across `(c, directive)` callbacks, outer `c.set()`/`param`/`query`/`header`, `undefined` coercion, `contentSecurityPolicyReportOnly`, `NONCE` + block-body + 0-arg mix, `hono/combine` `except()`, and 404) in `tests/e2e/hono-middleware.test.ts` plus unit test `secure_headers_csp_dynamic_callback_fuses_and_rejects_async` in `middleware_bindings.rs`.

## [1.1.108] - 2027-01-02

### Added
- **Zero-Context AOT fusion for `secureHeaders` CSP `NONCE` directives (`crates/pyris-compiler/src/codegen/analysis.rs`, `middleware_bindings.rs`, `middleware_official.rs`, `mod.rs`, `runtime_mw.rs`)**:
  - Extended `OfficialMwBindings` and `parse_csp_object` (`CspValue::{Static, DynamicWithNonce}`, `is_nonce_ident`) to fuse `NONCE` symbols inside `contentSecurityPolicy` and `contentSecurityPolicyReportOnly` (both scalar values and directive arrays, with aliased or default imports from `hono/secure-headers`), eliminating `__PyrisContext` and pruning `hono/secure-headers` and `hono/combine` imports.
  - Lowered `NONCE`-bearing CSP directives into `CustomMwStep::LocalConst` (`__PYRIS_MW_nonce = (<outer_nonce_ph> || __pyris_nonce())`), `CustomMwStep::SetVar("secureHeadersNonce")`, and `CustomPostStep::SetHeader`, preserving exact `hono@5.0.0` outer preset `c.set("secureHeadersNonce", ...)` reuse, `c.get("secureHeadersNonce")` propagation, and `hono/combine` `except()` skip guards.
  - Added on-demand Web Standards `__pyris_nonce()` runtime helper (`crypto.getRandomValues` + base64url, tree-shaken to 0 bytes when unused) and verified zero dead symbols / zero clones via `@karikomi` (`85 modules, 69,776 SLOC | dead=0, clones=0`).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, covering `contentSecurityPolicy` + `contentSecurityPolicyReportOnly`, outer preset `secureHeadersNonce` reuse, `hono/combine` `except()`, and import/`__PyrisContext` pruning) in `tests/e2e/hono-middleware.test.ts` plus unit test `secure_headers_csp_nonce_fuses_zero_context_and_tree_shakes_helper` in `middleware_bindings.rs`.

## [1.1.107] - 2027-01-02

### Added
- **Zero-Context AOT fusion for `ipRestriction(getConnInfo, rules, onError)` 3rd-arg `onError` callbacks (`crates/pyris-compiler/src/codegen/inliner_types.rs`, `middleware_types.rs`, `middleware_official.rs`, `dispatch_guards.rs`, `dispatch_inlined.rs`, `dispatch_404.rs`, `dispatch_not_found.rs`, `dispatch_chain.rs`, `analysis.rs`, `analysis_404.rs`)**:
  - Extended `parse_mw_error_response_fn_with_first_arg` and `IpRestrictionGuard` to fuse 3-argument `ipRestriction(getIP, rules, onError)` callbacks — including `(remote, c) => ...`, destructured `({ addr, type }, c) => ...`, block-body arrows, `function(remote, c)`, `async`/`await` callbacks, `throw new HTTPException(...)`, and explicit `undefined` — eliminating `__PyrisContext` and pruning `hono/ip-restriction` and `hono/combine` imports.
  - Preserved exact `hono@5.0.0` semantics: missing or invalid IP addresses (`!addr` / `ip4 === -1`) continue throwing default `403 Forbidden` without invoking `onError`, while denied or non-allowed IPs lazily materialize `{ addr, type }` only on the blocked branch (`addressType || (addr.includes(":") ? "IPv6" : "IPv4")`), preserve `HEAD` empty-body parity, merge outer `cors()`/`requestId()`/`c.set()`/`pre`/`post` headers, resolve route `c.req.param()` placeholders, and work across `hono/combine` `except()`/`some()` and 404 paths.
  - Shared `emit_mw_on_error_return` between `BodyLimitGuard` and `IpRestrictionGuard` to maintain zero dead symbols and zero structural clones (`@karikomi`: `85 modules, 69,624 SLOC | dead=0, clones=0`).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 61 assertions across 19 scenarios covering `denyList` static/CIDR, `allowList`, destructured `{ addr, type }`, `ConnInfo`, missing/invalid IP, `HEAD` route & 404, outer `cors()`+`requestId()`+`c.set()`+`:id`, `HTTPException(451)`, `async` helper, `except()`, and `undefined`) in `tests/e2e/hono-middleware.test.ts` plus unit tests in `middleware_types.rs`.

## [1.1.106] - 2027-01-01

### Fixed
- **404 fusion placeholder resolution for `timing({ enabled, crossOrigin })` and `cache({ cacheName, keyGenerator })` (`crates/pyris-compiler/src/codegen/dispatch_not_found.rs`)**:
  - Resolved `__PYRIS_MW_GET_*` placeholders for `mw.timings` and `mw.caches` in `dispatch_not_found.rs` identically to `dispatch_chain.rs`, fixing a runtime `ReferenceError` where outer `c.set()` variables referenced by `timing({ crossOrigin: (c) => c.get(...) })` leaked unresolved into fused 404 handlers.

### Testing & Quality
- **Cycle 105–107 callback fusion mutation-resistance hardening & module hygiene audit (`crates/pyris-compiler/tests/yusaburi_c108_callbacks.rs`, `crates/pyris-compiler/src/codegen/middleware_types.rs`)**:
  - Audited Cycle 105–107 (`timeout`, `timing`, `bearerAuth`/`basicAuth` dynamic error callbacks) codegen diffs via `@yusaburi` surgical micro-mutation testing (`--diff v1.1.102`), raising raw kill rate from **20.8% (`5/24`)** to **87.5% (`21/24`)** with **100.0% effective kill score** (`422/422` strong tests, `0` weak, `0` hollow, `3` line-grounded equivalent-mutant witnesses verified via `yusaburi verify --require-shake --fail-on-weak --min-score 80.0`).
  - Added boundary regression tests covering `timeout(ms, exception)` arity/async/block/`undefined`/identifier/3-arg/`has_user_call`/post-guard `const __pyris_` boundaries, `timing` 404 single/param-path/placeholder/`has_user_call` boundaries, `bearerAuth` outer `requestId()` header-probe merging and sync-before-async `first_async_idx` ordering, and `TimingMw`/`TimeoutMw` placeholder unit tests.
  - Confirmed zero dead symbols and zero structural clones via `@karikomi` (`85 modules, 69,260 SLOC | dead=0, clones=0`) and verified all non-`lib.rs` compiler `.rs` files remain under the 2,500-line hygiene ceiling via `@mitori` (largest: `middleware_types.rs` at `2,277` lines, `inliner.rs` at `2,185` lines).

## [1.1.105] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `bearerAuth` & `basicAuth` dynamic error message callbacks (`crates/pyris-compiler/src/codegen/analysis.rs`, `mod.rs`, `runtime.rs`, `dispatch_return.rs`, `middleware_auth.rs`)**:
  - Extended `extract_bearer_auth_extended` to fuse `noAuthenticationHeader.{message, wwwAuthenticateHeader}`, `invalidAuthenticationHeader.{message, wwwAuthenticateHeader}`, and `invalidToken.{message, wwwAuthenticateHeader}` (plus legacy `noAuthenticationHeaderMessage`, `invalidAuthenticationHeaderMessage`, `invalidTokenMessage`) supporting sync/async `(c) => ...` callbacks, static objects (JSON), `Response` returns, and property-order-independent `prefix`/`realm` resolution, eliminating `__PyrisContext` and pruning `hono/bearer-auth` and `hono/combine` imports.
  - Extended `extract_basic_auth_extended` to fuse static `username`/`password` alongside `verifyUser` with sync/async/object `invalidUserMessage` callbacks, while tracking per-guard `first_async_idx` so outer `async` middleware stays properly awaited.
  - Added on-demand `__pyris_auth_err(status, www, msg, wwwPrefix, allowRes)` runtime helper (`needs_auth_err_helper`, 0 bytes when unused) and extended `emit_custom_guard_return` in `dispatch_return.rs` to preserve `HEAD` empty-body parity and merge outer `cors()`/`requestId()`/`pre`/`post`/`pre_dyn` headers (including `set-cookie` append) via an outer probe.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 54 assertions across 17 multi-scope and single-scope `bearerAuth`/`basicAuth` error callback, object message, `Response` return, `HEAD`, outer `cors()`+`requestId()`, and `hono/combine` `except()` scenarios) in `tests/e2e/hono-middleware.test.ts`.

## [1.1.104] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `timing({ enabled, crossOrigin })` dynamic predicate/origin callbacks (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_official.rs`, `dispatch_helpers.rs`, `dispatch_chain.rs`, `analysis.rs`, `analysis_404.rs`)**:
  - Extended `TimingMw` with `enabled_cb` and `cross_origin_cb` (`Option<MwCallbackExpr>`) and wired `rewrite_sync_mw_callback_fn` (plus top-level `const` string folding for `totalDescription` and static `crossOrigin`) to fuse expression arrows, block-body arrows, and `function(c)` expressions directly into `emit_timing_setup_and_finish`, eliminating `__PyrisContext` and pruning `hono/timing` and `hono/combine` imports.
  - Preserved exact `hono@5.0.0` `timing` evaluation semantics: `crossOrigin(c)` is evaluated only when `enabled(c)` is truthy and mapped via `typeof v === "string" ? v : v ? "*" : null`, with full `setMetric`/`startTime`/`endTime`, outer `c.set()` and route `c.req.param()` placeholder resolution, `hono/combine` `except()` skip guards, and 404 fusion placeholder guards.
  - Extracted shared `mw_cb_uses_placeholders` helper in `middleware_types.rs` (deduplicating `CacheMw` and `TimingMw` to maintain `0` dead symbols and `0` structural clones under `@karikomi`).
  - Added Differential E2E parity tests (`--fail-on-fallback` + live `hono@5.0.0`, 50 assertions across 15 multi-scope & single-scope header/query/param/`c.get`/`setMetric`/`except`/404 scenarios) in `tests/e2e/hono-middleware.test.ts` plus unit tests in `middleware_types.rs`.

## [1.1.103] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `timeout(ms, exception)` custom `HTTPException` instances and factory callbacks (`crates/pyris-compiler/src/codegen/inliner_types.rs`, `middleware_types.rs`, `middleware_official.rs`, `runtime.rs`, `dispatch_chain.rs`, `dispatch_inlined.rs`, `analysis.rs`)**:
  - Added `parse_timeout_exception_arg` and `TimeoutCustomException` to fuse static `new HTTPException(...)` instances and synchronous `(c) => new HTTPException(...)` / `(c) => { return new HTTPException(...); }` / `function(c) { return new HTTPException(...); }` factories (including custom `{ message }` and `{ res: Response.json(...) | new Response(...) }` payloads), eliminating `__PyrisContext` and pruning `hono/timeout`, `hono/http-exception`, and `hono/combine` imports.
  - Extended `__pyris_timeout(p, ms, hdr)` to lazily invoke callable `hdr()` factories only when the timer expires, preserving outer `cors()` / `requestId()` / `pre` / `post` throw headers, `HEAD` empty-body parity, outer `c.set()` and route `c.req.param()` placeholder resolution, and `hono/combine` `except()` guards while safely falling back for `async` factories or post-guard scoped variable captures.
  - Extracted shared `inline_response_uses_placeholders` and `push_inline_response_exprs` helpers in `middleware_types.rs` (deduplicating `BodyLimitGuard` and `TimeoutMw` to maintain `0` dead symbols and `0` structural clones under `@karikomi`).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 31 assertions across fast/slow/HEAD, outer `cors()`+`requestId()`+`c.set()`+`param`, static/block/function factories, and `hono/combine` `except()`) in `tests/e2e/hono-middleware.test.ts` plus unit tests in `middleware_types.rs`.

## [1.1.102] - 2027-01-01

### Testing & Quality
- **Cycle 101–103 callback fusion mutation-resistance hardening & module hygiene audit (`crates/pyris-compiler/tests/yusaburi_c104_callbacks.rs`, `crates/pyris-compiler/src/codegen/middleware_types.rs`)**:
  - Audited Cycle 101–103 (`requestId({ generator })`, `cache({ keyGenerator, cacheName })`, `bodyLimit({ onError })`) codegen diffs via `@yusaburi` micro-mutation testing (`--diff 8d79dca`), raising raw kill rate from **19.0% (`4/21`)** to **85.7% (`18/21`)** with **100.0% effective kill score** (`415/415` strong tests, `0` weak, `0` hollow, `3` line-grounded equivalent-mutant witnesses verified via `yusaburi verify --require-shake --fail-on-weak --min-score 80.0`).
  - Added boundary regression tests covering `bodyLimit({ onError })` arity/block/async/`undefined`/identifier/`__JSON_200` guards, `requestId({ generator })` `undefined`/identifier/zero-route global `try/catch`/param-path 404 boundaries, `cache({ keyGenerator, cacheName })` async-literal `await`/zero-route global `try/catch`/single-vs-dual disjoint 404 boundaries, and `RequestIdMw`/`CacheMw` `__PYRIS_MW_GET_` placeholder detection unit tests.
  - Confirmed zero dead symbols and zero structural clones via `@karikomi` (`84 modules, 68,251 SLOC | dead=0, clones=0`) and verified all compiler `.rs` files remain under the 2,500-line hygiene ceiling via `@mitori` (largest: `inliner.rs` at 2,185 lines).

## [1.1.101] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `bodyLimit({ onError: (c) => ... })` custom error callbacks (`crates/pyris-compiler/src/codegen/inliner_types.rs`, `middleware_types.rs`, `middleware_official.rs`, `dispatch_guards.rs`, `dispatch_inlined.rs`, `dispatch_404.rs`, `dispatch_chain.rs`, `analysis.rs`)**:
  - Added `parse_mw_error_response_fn` and `BodyLimitOnError` to fuse expression-body arrows, block-body returns, `throw new HTTPException(...)`, `function(c)`, and 0-arg `onError` callbacks across both the synchronous `Content-Length` fast path and the async `ReadableStream` fallback path, eliminating `__PyrisContext` and pruning `hono/body-limit` and `hono/combine` imports.
  - Preserved exact `hono@5.0.0` semantics via shared `emit_body_limit_error_return`: non-throwing `onError` returns retain outer `cors()` / `requestId()` / `pre` / `post` headers (`&outer_refs`) and short-circuit `hono/combine` `some()`/`except()` branches, while thrown `HTTPException`s follow throw-outer header semantics (`&throw_outer_refs`), with full outer `c.set()` and route `c.req.param()` placeholder resolution.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 40 assertions across 12 `Content-Length`, chunked `ReadableStream`, 404, outer `cors()`+`requestId()`+`c.set()`+`param`, custom `HTTPException`, and `hono/combine` `except()` scenarios) in `tests/e2e/hono-middleware.test.ts` plus unit tests in `middleware_types.rs`.

## [1.1.100] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `cache({ keyGenerator, cacheName })` sync/async callbacks (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_official.rs`, `dispatch_helpers.rs`, `runtime_mw.rs`, `dispatch_chain.rs`, `analysis.rs`, `analysis_404.rs`)**:
  - Extended `CacheMw` with `cache_name_cb` and `key_generator_cb` (`Option<MwCallbackExpr>`) and extracted sync/async `(c) => string | Promise<string>` callbacks via `rewrite_mw_callback_fn` (plus top-level `const` string folding for `cacheName`), eliminating `__PyrisContext` and pruning `hono/cache` and `hono/combine` imports.
  - Extended `__pyris_cache` / `__pyris_cache_async` to evaluate `keyGenerator` before `cacheName` identically to `hono@5.0.0`, resolving outer `c.set()` / route `c.req.param()` / `c.env` placeholders in `dispatch_chain.rs` while guarding 404 fusion against unresolved placeholders in `analysis_404.rs`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0` with emulated `CacheStorage`, 66 assertions covering sync/async `keyGenerator` & `cacheName`, `vary`, `cacheControl`, `cacheableStatusCodes`, `Authorization` bypass, and `hono/combine` `except()`) in `tests/e2e/cloudflare-workers.test.ts`.

## [1.1.99] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `requestId({ generator: (c) => ... })` callbacks (`crates/pyris-compiler/src/codegen/inliner_mw.rs`, `inliner.rs`, `middleware_types.rs`, `middleware_official.rs`, `dispatch_guards.rs`, `dispatch_chain.rs`, `dispatch_not_found.rs`, `analysis.rs`, `analysis_404.rs`)**:
  - Added `rewrite_sync_mw_callback_fn` (shared with `rewrite_mw_callback_fn`) and `RequestIdMw::generator_cb` to fuse synchronous arrow-expression, block-body, and 0-arg `generator` callbacks directly into `emit_request_id_stmt`, eliminating `__PyrisContext` and pruning `hono/request-id` and `hono/combine` imports.
  - Matches `hono@5.0.0` `requestId` semantics across custom `headerName` / empty `headerName: ""` / `limitLength`, incoming header reuse vs. invalid/over-limit regeneration, outer `c.set()` / route `c.req.param()` placeholder resolution (resolved prior to self-`requestId` promotion to avoid TDZ), `hono/combine` `except()`, and 404 responses.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 43 assertions across 13 scenarios) in `tests/e2e/hono-middleware.test.ts`.

## [1.1.98] - 2027-01-01

### Changed
- **Periodic `@yusaburi` mutation-resistance audit & `@karikomi`/`@mitori` module hygiene inspection (`crates/pyris-compiler/src/codegen/dispatch_cors.rs`)**:
  - Audited all `406/406` test oracles (`0` weak, `0` hollow) and ran surgical micro-mutations across Cycle 97–99 codegen modules (`dispatch_cors.rs`, `dispatch_chain.rs`, `dispatch_not_found.rs`, `middleware_official.rs`), lifting mutation kill rate from `19/23 (82.6%)` to **`23/23 (100.0% raw / 100.0% effective, 0 waivers)`** (`yusaburi verify --require-shake --fail-on-weak --min-score 80.0` PASS).
  - Added focused unit tests in `crates/pyris-compiler/src/codegen/dispatch_cors.rs` covering outer middleware self-`pre_dyn` retention on `OPTIONS` preflight, later `pre_dyn` override suppression of non-`set-cookie` headers while preserving `set-cookie` entries, and `emit_conditional_cors_headers_js` `Vary: Origin` guards for wildcard `CorsOrigin::Any` and `omit_vary = true`.
  - Confirmed `@karikomi` (`crates/`): `83` modules, `67,366` SLOC, `0` dead symbols, `0` clone groups, and all compiler `.rs` modules well under the `2,500`-line cap (max `inliner.rs` `2,184` lines).

## [1.1.97] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `cors({ allowMethods: (origin, c) => string[] | Promise<string[]> })` callbacks (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_official.rs`, `dispatch_cors.rs`, `dispatch_chain.rs`, `dispatch_not_found.rs`, `analysis.rs`)**:
  - Extended `CorsMw` with `allow_methods_cb: Option<MwCallbackExpr>` and extracted sync/async `allowMethods` function callbacks via `rewrite_mw_callback_fn`, pruning `hono/cors` and `hono/combine` imports completely.
  - Emitted `OPTIONS` preflight evaluation in `emit_cors_preflight_return_ex` with zero overhead on non-`OPTIONS` routes (`GET`/`POST` stay synchronous even when `allowMethods` is `async`), matching `hono@5.0.0` semantics for empty arrays (`[]` omits `Access-Control-Allow-Methods`), missing `Origin` header (`""`), combined dynamic `origin` + dynamic `allowMethods`, outer `pre_dyn` `Vary` append ordering, and `hono/combine` `except()`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 55 assertions across 17 `GET` / `OPTIONS` / `404` scenarios) in `tests/e2e/hono-middleware.test.ts`.

## [1.1.96] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `cors()` combined with pre-`next()` `Vary` append (`c.header("Vary", ..., { append: true })`) across matched routes and 404 responses (`crates/pyris-compiler/src/codegen/dispatch_chain.rs`, `dispatch_not_found.rs`)**:
  - Extracted shared `merge_pre_dyn_headers_with_cors_vary` helper so unconditional non-wildcard `cors()` paired with static or dynamic pre-`next()` `Vary` appends sets `CorsMw::omit_vary = true` and appends trailing `("vary", "\"Origin\"", true)` after `pre_dyn` and handler headers, matching `hono@5.0.0` `Headers.append` ordering (including `Accept-Language, Origin`, dynamic `X-Tenant, Origin`, and duplicate `Origin, Origin`) while preserving safe fallback for runtime-conditional `except(cond, cors(...))` or `post`/`post_delete` `Vary` mutations.

### Fixed
- **Outer `pre_dyn` header & `Vary` append ordering parity on `OPTIONS` CORS preflight responses (`crates/pyris-compiler/src/codegen/dispatch_cors.rs`)**:
  - Updated `emit_cors_preflight_return_ex` to apply outer `pre_dyn` headers on `204` preflight responses (with zero overhead when empty) and defer `Vary: Origin` and `Vary: Access-Control-Request-Headers` appends behind outer `pre_dyn` `Vary` entries across single, list, wildcard, and dynamic-origin `cors()`.
  - Guarded `is_pure_static_header_mw` against unresolved `__PYRIS_MW_` / `__pyris_chd` `pre_dyn` expressions and added `m.pre_dyn.is_empty()` to `is_options_noop_mw`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 68 assertions across 22 `GET` / `OPTIONS` / `404` scenarios) in `tests/e2e/hono-middleware.test.ts` and updated unit/integration assertions in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.95] - 2027-01-01

### Fixed
- **Unified E2E test suites onto the freshly built `target/debug/pyris` binary to eliminate CI `ENOENT` and local stale-binary drift (`tests/e2e/hono-middleware.test.ts`, `tests/e2e/multi.test.ts`, `tests/e2e/combine-except.test.ts`, `tests/e2e/pyris.test.ts`)**:
  - Replaced all 20 hardcoded `target/release/pyris` paths across `tests/e2e/hono-middleware.test.ts` (15), `tests/e2e/multi.test.ts` (4), and `tests/e2e/combine-except.test.ts` (1) with `target/debug/pyris`, matching `bun run test:e2e`'s `cargo run -p pyris-cli` build target so clean CI runners (`ci.yml`) no longer fail with `ENOENT` and local runs always execute the freshly compiled binary.
  - Added a regression guard test in `tests/e2e/pyris.test.ts` verifying that no `tests/e2e/*.test.ts` file hardcodes the release binary path.

## [1.1.94] - 2027-01-01

### Changed
- **Preventive responsibility split of oversized compiler modules (`crates/pyris-compiler/src/handler_helpers.rs`, `client_gen.rs`)**:
  - Split `handler_helpers.rs` (`2,485` -> `916` lines) by extracting cross-file handler/middleware/const resolution into `handler_helpers/external.rs` (`1,596` lines).
  - Split `client_gen.rs` (`2,405` -> `731` lines) by extracting Zod/Standard Schema type emission into `client_gen/schema.rs` (`1,091` lines) and expression type inference into `client_gen/type_infer.rs` (`619` lines), keeping all compiler modules well below the `2,500`-line architectural ceiling with zero dead symbols or structural clones (`@karikomi`: `83` modules, `67,047` SLOC, `dead=0`, `clones=0`).
- **Mutation-tested oracle hardening (`crates/pyris-compiler/src/handler_helpers/external.rs`, `codegen/analysis_prune.rs`, `tests/yusaburi_c96_guards_and_prune.rs`)**:
  - Added targeted unit and integration tests for template-literal cross-file `const` folding, selective relative-import pruning (`is_prunable_imported_const_import`), and outer non-append vs. `Set-Cookie` append header semantics in `emit_jwt_guard_parts`, lifting `@yusaburi` surgical micro-mutation score from `70.8%` (`17/24`) to `95.8%` raw / `100.0%` effective (`23/24` killed + `1` grounded equivalent `Vec::with_capacity` hint, `404/404` strong tests, `0` hollow, `0` weak).

### Fixed
- **Omit `Vary: Origin` when an inner guard inside `hono/combine` `every(cors(...), ...)` throws `HTTPException` (`crates/pyris-compiler/src/codegen/middleware_types.rs`, `middleware_official.rs`, `dispatch_chain.rs`, `dispatch_return.rs`, `dispatch_cors.rs`, `dispatch_guards.rs`, `dispatch_inlined.rs`, `dispatch_404.rs`, `dispatch_not_found.rs`)**:
  - Tracked shared `hono/combine` `every(...)` group membership (`combine_group`) on `StaticHeaderMw` and added `guard_outer_mws_for_throw` + `CorsMw::omit_vary` so official guards (`bearerAuth`, `basicAuth`, `csrf`, `ipRestriction`, `bodyLimit`, `some(...)`, `jwt`) inside the same `every(...)` chain preserve pre-`next()` `Access-Control-Allow-Origin` while omitting post-`next()` `Vary: Origin` on `HTTPException` throws, matching `hono@5.0.0` `compose()` semantics identically.

## [1.1.93] - 2027-01-01

### Fixed
- **Outer `cors()` & `requestId()` headers preserved on official guard short-circuit `401` / `403` / `413` responses (`crates/pyris-compiler/src/codegen/dispatch_guards.rs`, `dispatch_inlined.rs`, `dispatch_404.rs`, `dispatch_not_found.rs`)**:
  - Added unified `emit_official_guard_return` (backed by `emit_custom_guard_return`) and routed `bearerAuth`, `basicAuth`, `bodyLimit`, `ipRestriction`, `csrf`, and `hono/combine` `some(...)` short-circuit returns across route dispatch (`dispatch_inlined.rs`), 404 guards (`dispatch_404.rs`), and unified 404 (`dispatch_not_found.rs`) through it, preserving outer `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Access-Control-Expose-Headers`, `Vary: Origin`, `X-Request-Id`, and `pre_dyn` headers (with zero overhead when no outer CORS/`requestId` is present) while removing spurious `content-type: text/plain; charset=UTF-8` on `HTTPException`-based guards (`bearerAuth`, `basicAuth`, `bodyLimit`) to match `hono@5.0.0`.
  - Extended `emit_jwt_guard_parts` to apply static/dynamic/conditional outer `cors()`, `requestId()`, and `pre_dyn` headers onto `__pyris_jwt_401(...)` responses.
  - Updated `dispatch_404.rs` to collect covering outer middlewares via `mw_path_covers(op, mw_path)` so scoped 404 guard short-circuits (e.g., `/bearer/missing` under `app.use("/bearer/*", cors(...))`) preserve outer CORS headers identically to `hono@5.0.0`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 35 assertions across 11 scenarios covering `bearerAuth`, `basicAuth`, `bodyLimit`, `ipRestriction`, `jwt`, wildcard `cors()`, `some(bearerAuth, basicAuth)`, dynamic `cors({ origin: fn })`, `requestId()`, and scoped 404) in `tests/e2e/hono-middleware.test.ts`.

## [1.1.92] - 2027-01-01

### Added
- **Local & cross-file `const` configuration folding inside relative middleware modules for Zero-Context AOT (`crates/pyris-compiler/src/handler_helpers.rs`)**:
  - Added `collect_module_relative_consts` in `resolve_export_recursive` (with per-specifier `visiting.clone()` cycle isolation so sibling specifiers from the same config module resolve cleanly) and seeded `extract_module_handler_exports_with_consts` with resolved relative-imported `ExportedBinding::Const` values alongside local module-private `const` bindings.
  - Added `format_const_value_js` and `render_official_arg_expr` so `try_extract_official_mw_call_from_call` folds local and relative-imported `const` strings, non-negative integers (including constant arithmetic such as `2 * KB`), and string arrays directly into JS literals inside object, array, and top-level arguments (preserving shorthand property expansion `{ token }` -> `{ token: "..." }` while still rejecting mutable `let` or non-const private identifiers via `private_idents`).
  - Extended `resolve_combine_cond_arg` to resolve `ExternalConstValue::Str` identifiers (and arrays containing them) inside `hono/combine` `except(HEALTH_PATH, ...)` conditions within relative middleware modules.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, `./config.ts` -> `./mw.ts` -> `./app.ts` covering `cors`, `bodyLimit`, `bearerAuth`, `poweredBy`, `every`, `except`, OPTIONS preflight, `/api/health` exempt, `401` local realm, `413` `bodyLimit`, `200` POST, 100% `__PyrisContext` elimination, and pruning of all 7 relative/official imports) in `tests/e2e/multi.test.ts`, and expanded unit test `extracts_official_mw_factories_and_rejects_private_const_refs` to verify both pure `const` folding and mutable `let` rejection.

## [1.1.91] - 2027-01-01

### Added
- **Cross-file `export const` configuration constant folding into Zero-Context AOT (`crates/pyris-compiler/src/handler_helpers.rs`, `analyzer.rs`, `project.rs`, `ir.rs`, `codegen/middleware_bindings.rs`, `codegen/middleware_official.rs`, `codegen/analysis_prune.rs`, `codegen/mod.rs`)**:
  - Extended `extract_module_handler_exports` and `ExternalBindings` to evaluate side-effect-free cross-file `export const` strings, non-negative integers (including constant arithmetic like `2 * KB`), string arrays (with `source_mutates_const_array` mutation checks), `export { ... }` aliases, `export default` primitives/arrays, and transitive barrel re-exports (`export { ... } from "./..."`, `export * from "./..."`), propagating them through `AppIR.external_consts` (with conflict-safe sub-app merging in `project.rs`) into `OfficialMwBindings`.
  - Upgraded `poweredBy({ serverName })` in `codegen/middleware_official.rs` to use `official.resolve_const_str` so both local and cross-file `const` server names fuse to Zero-Context AOT alongside `cors`, `bearerAuth`, `basicAuth`, `jwt`, `bodyLimit`, `timeout`, `csrf`, `compress`, `cache`, `prettyJSON`, `languageDetector`, and `ipRestriction`.
  - Added `is_prunable_imported_const_import` in `codegen/analysis_prune.rs` with a post-codegen `fetch_buf` safety net in `codegen/mod.rs`, automatically pruning relative config/barrel imports once all their constants are folded while preserving any import still referenced in emitted route handlers (`ReferenceError`-free).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 27 assertions across `./config.ts`, `./barrel.ts`, `./runtime-const.ts`, `./sub.ts`, `./app.ts`) in `tests/e2e/multi.test.ts` and unit soundness test `extracts_cross_file_const_values_and_rejects_mutated_or_side_effectful` in `crates/pyris-compiler/src/handler_helpers.rs`.

### Fixed
- **Outer `cors()` `Vary: Origin` header preserved on `bodyLimit` `413 Payload Too Large` and plain-text status guard returns (`crates/pyris-compiler/src/codegen/dispatch_guards.rs`)**:
  - Updated `emit_plain_text_status_hdr` to apply `append_vary_header(&mut h, "Origin")` when an outer non-wildcard `cors()` middleware (`skip_cond.is_none()`) wraps an inner early-return guard such as `bodyLimit`, matching `hono@5.0.0` response headers.

## [1.1.90] - 2027-01-01

### Changed
- **Preventive responsibility split of `crates/pyris-compiler/src/analyzer.rs` (`2,495` -> `1,632` lines)**:
  - Extracted `createFactory` / `new Factory` option parsing and static `initApp` replay into `crates/pyris-compiler/src/analyzer/factory.rs` (`408` lines).
  - Extracted handler/middleware/`hono/combine` binding resolution, `defineHandler`/`composeHandlers`/`factory.createHandlers` chain extraction, `is_known_pure_mw_pkg`, and `has_reassignment` into `crates/pyris-compiler/src/analyzer/bindings.rs` (`499` lines), keeping all existing crate APIs unchanged and all compiler `.rs` modules well under `2,500` lines (`@karikomi`: `79` modules, `66,456` SLOC, `0` dead symbols, `0` structural clones).

### Testing
- **Periodic `@yusaburi` mutation & oracle audit across `analyzer/bindings.rs`, `handler_helpers.rs`, and `codegen/dispatch_return.rs`**:
  - Audited `401/401` repository test oracles (`0` weak, `0` hollow) and raised surgical micro-mutation kill rate from `20/24 (83.3%)` to **`23/24 (95.8% raw / 100.0% effective, 1 line-grounded equivalent waiver)`** (seismic gate `verify --require-shake --min-score 80.0` PASS).
  - Added unit tests in `crates/pyris-compiler/src/codegen/dispatch_return.rs` (`redirect_dynamic_post_delete_location_suppresses_dyn_location_set`, `emit_custom_guard_return_does_not_self_override_same_mw_pre_dyn`, `emit_custom_guard_return_skips_outer_pre_dyn_with_mw_local_value_placeholder`) and integration tests in `crates/pyris-compiler/tests/yusaburi_c92_analyzer_dispatch.rs`.

## [1.1.89] - 2027-01-01

### Added
- **Cross-file Zero-Context AOT resolution for relative-imported official Hono middleware factory & `hono/combine` bindings (`crates/pyris-compiler/src/handler_helpers.rs`, `crates/pyris-compiler/src/analyzer.rs`)**:
  - Extended `extract_module_handler_exports` and `ExternalBindings` to resolve pure official `hono/*` middleware factory calls (e.g., `cors(...)`, `poweredBy(...)`, `bearerAuth(...)`, including aliased imports like `import { cors as myCors } from "hono/cors"` and `export default poweredBy(...)`) and recursive `hono/combine` compositions (`every(...)`, `some(...)`, `except(cond, ...)`) across relative imports and barrel re-exports (`export { ... } from "./..."`).
  - Rewrote resolved official callees to collision-free synthetic aliases (`__pyris_ext_<imported>`) injected into `Analyzer.imports` via `ExternalBindings.synthetic_imports`, enabling `collect_official_mw_bindings` to fuse them directly into Zero-Context AOT and `is_prunable_official_mw_import` to prune all fused official and relative imports automatically while keeping any un-fused fallback sound with zero `ReferenceError`.
  - Shared `pub(crate) fn is_known_pure_mw_pkg` from `analyzer.rs` (zero structural clones) and enforced `is_pure_official_arg_expr` + `private_idents` filtering so factory calls referencing private module constants or impure expressions safely fall back.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 29 assertions across `./mw.ts`, `./barrel.ts`, `./app.ts` covering aliased `cors`, `poweredBy`, `bearerAuth`, `every`, `except`, `export default`, OPTIONS preflight, 401/200/404 parity, 100% `__PyrisContext` elimination, and pruning of all 6 relative/official imports) in `tests/e2e/multi.test.ts` and unit test `extracts_official_mw_factories_and_rejects_private_const_refs` in `crates/pyris-compiler/src/handler_helpers.rs`.

## [1.1.88] - 2027-01-01

### Added
- **Cross-file Zero-Context AOT resolution for relative-imported plain `export const`, `export function`, `export { ... }`, `export default`, and barrel re-exports (`crates/pyris-compiler/src/handler_helpers.rs`, `crates/pyris-compiler/src/analyzer.rs`)**:
  - Extended `extract_module_handler_exports` to extract self-contained plain `export const` arrow/function expressions, `export function` / `export async function` declarations, local hoisted `function` + `export { ... }`, and `export default` arrow/function/identifier bindings alongside transitive named (`export { ... } from "./..."`) and wildcard (`export * from "./..."`) barrel re-exports, unlocking full Zero-Context AOT fusion and relative import pruning across files.
  - Enforced strict soundness guards: private constants/helpers/imports and exported peer functions are always recorded in `private_idents` (filtered by `references_any` for zero `ReferenceError`), generator/recursive/reassigned functions (`pub(crate) fn has_reassignment`) are excluded, and modules containing top-level side-effect statements or impure initializers (`expr_may_have_side_effect`) suppress plain export inlining so module side effects are never pruned.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 33 assertions across `./mw.ts`, `./handlers.ts`, `./barrel.ts`, `./app.ts` with `every(...)`, `except([isPublic, "/admin/open"], adminGuard)`, `app.notFound(customNotFound)`, `export default`, 100% `__PyrisContext` elimination, and relative/combine import pruning) in `tests/e2e/multi.test.ts` and unit soundness tests in `crates/pyris-compiler/src/handler_helpers.rs`.

### Fixed
- **Outer middleware dynamic pre-`next()` headers preserved on inner guard short-circuit returns (`crates/pyris-compiler/src/codegen/dispatch_return.rs`)**:
  - Updated `emit_custom_guard_return` to propagate self-contained outer `StaticHeaderMw.pre_dyn` headers (respecting override precedence from later outer `pre`, `post`, and short-circuit `extra_headers`) onto inner short-circuit guard responses, fixing missing dynamic headers (such as `X-Trace`) when an inner guard returns early.

## [1.1.87] - 2027-01-01

### Added
- **Zero-Context AOT resolution for top-level named `const`/`function` handlers, middlewares, pure official factory bindings, and `hono/combine` inner identifiers (`crates/pyris-compiler/src/analyzer.rs`)**:
  - Extended `Analyzer` to register top-level `const` function literals (`ArrowFunctionExpression` / `FunctionExpression`), top-level hoisted `function` / `async function` declarations (guarded against reassignment via `has_reassignment` and anonymizing non-recursive function names on substitution so private declarations prune cleanly), and pure top-level `const` Hono middleware/`hono/combine` factory calls (`is_pure_mw_factory_call` / `is_pure_factory_expr` for `hono/*` and `@hono/zod-validator`).
  - Added recursive identifier resolution inside `hono/combine` `every(...)`, `some(...)`, and `except(cond, ...)` (`resolve_combine_call_js` / `resolve_except_cond_js`), resolving named middleware bindings, `createMiddleware(...)` bindings, and named predicate functions (including mixed predicate arrays `[isPublic, "/open"]`) across `app.use`, route handler lists, `app.notFound`, `app.onError`, `defineHandler`, `composeHandlers`, and `factory.createHandlers`.
  - Tracked substituted bindings in `used_mw_bindings` and `prunable_inlined_stmts` so private bindings that are fully inlined are pruned cleanly while exported bindings (`export const` / `export function`), unrelated helpers, reassigned functions, and impure factory calls remain intact and sound.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 60 assertions covering named `const`/`function`/hoisted handlers, `cors`/`poweredBy`/`bearerAuth` bindings, `every`/`some`/`except` composition, `app.notFound`, `app.onError`, `HEAD`, `export const` preservation, and 100% `__PyrisContext` + `hono/*` import elimination) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `named_const_function_and_combine_inner_bindings_zero_context_and_soundness` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.86] - 2027-01-01

### Testing
- **Periodic `@yusaburi` mutation & `< 2,500`-line audit across `codegen/middleware_fusion.rs`, `codegen/middleware_combine.rs`, and `codegen/dispatch_not_found.rs`**:
  - Audited `392/392` repository test oracles (`0` weak, `0` hollow) and verified all `codegen/*.rs` modules remain strictly under `2,500` lines (largest: `inliner.rs` at `2,184` lines; `@karikomi` on `crates/`: `76` modules, `65,391` SLOC, `0` dead symbols, `0` structural clones).
  - Raised surgical micro-mutation kill rate from `15/23 (65.2%)` to **`23/23 (100.0% raw / 100.0% effective, 0 equivalent waivers)`** (seismic gate `verify --require-shake --min-score 80.0` PASS) by adding `extract_static_header_mw_function_expression_arity_and_post_receiver_guard` in `codegen/middleware_fusion.rs` (`mut-018`, `mut-021`, `mut-024`), `emit_sync_404_guards_hoists_pre_cond_header_decl_outside_skip_cond` in `codegen/dispatch_not_found.rs` (`mut-010`), and `yusaburi_c88_combine_except_nested_multi_guard_array_pred_and_404_hoist_jwt` in `crates/pyris-compiler/tests/combine_except_predicate.rs` (`mut-002`, `mut-014`, `mut-016`, `mut-017`).

## [1.1.85] - 2027-01-01

### Added
- **Zero-Context AOT fusion for pre-`next()` custom middleware `c.header(key, value, { append: true/false })` (`codegen/middleware_types.rs`, `codegen/middleware_fusion.rs`, `codegen/middleware_custom_ctrl.rs`, `codegen/middleware_combine.rs`, `codegen/inliner_types.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_not_found.rs`)**:
  - Upgraded `StaticHeaderMw.pre_dyn` from `Vec<(String, String)>` to `Vec<(String, String, bool)>` and added `parse_header_append_arg` in `codegen/middleware_fusion.rs` (accepting `{ append: true }`, `{ append: false }`, and `{}` while safely rejecting spreads, unknown keys, and non-boolean expressions), unlocking full Zero-Context AOT fusion for static/dynamic pre-`next()` `c.header(..., { append })` calls across sequential statements, conditional pre-`next()` `if`/`switch`/`try`/loops, `hono/combine` `except(cond, customMw)`, outer-to-inner & same-middleware `set -> append` chains, early `return`/`HTTPException` guards, `Set-Cookie` append, route `{ append: true }` & non-append overrides, 404, and `HEAD`.
  - Preserved exact live `hono@5.0.0` header precedence in `dispatch_chain.rs` and `dispatch_not_found.rs` (emitting `.headers.append(...)` when `append || k == "set-cookie"`, keeping `!*d_app` non-append override semantics, and falling back safely when a pre-`next()` `Vary` append coexists with `cors()`).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 44 assertions across 10 scenarios with 100% `__PyrisContext` elimination and official import pruning) in `tests/e2e/hono-middleware.test.ts` and compiler integration tests (`pre_next_custom_mw_header_append_and_conditional_fuses_zero_context`, `pre_next_custom_mw_header_append_vary_with_cors_falls_back_safely`) in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.84] - 2027-01-01

### Added
- **Zero-Context AOT fusion for `hono/combine` `except(cond, customMw)` with pre-`next()` `c.header(...)` / `setCookie(...)` + early `return`/`HTTPException` guards and unified 404 static `except_paths` (`codegen/middleware_combine.rs`, `codegen/middleware_fusion.rs`, `codegen/middleware_types.rs`, `codegen/inliner_types.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch_404.rs`, `codegen/dispatch_not_found.rs`)**:
  - Added `lift_pre_headers_into_custom_steps` in `codegen/middleware_combine.rs` and hoisted `let __pyris_chd...` declarations outside `if (!(skip_js === true))` in `dispatch_inlined.rs`, `dispatch_404.rs`, and `dispatch_not_found.rs`, unlocking full Zero-Context AOT fusion for `except(pred, customMw)` and nested `except(pred1, except(pred2, customMw))` with static/dynamic pre-`next()` `c.header(...)`, `setCookie(...)`, early `return`/`HTTPException` guards, and post-`next()` `c.header(...)`.
  - Preserved `append = (k == "set-cookie")` when merging `pre_dyn_headers` into early `ReturnStatement` and `ThrowStatement` guards in `parse_mw_guard_response` (`codegen/inliner_types.rs`), removing the legacy rejection of `setCookie`/`setSignedCookie` or conditional pre-`next()` headers combined with early guards in `codegen/middleware_fusion.rs` (and pruning unused `CustomMwStep::has_any_guard`).
  - Extended `emit_unified_404_middlewares` (`codegen/dispatch_not_found.rs`) to fuse simple static `except_paths` (e.g., `except("/c/open", customMw)`) via specificity-ordered scope branches so 404 handling eliminates `__PyrisContext` and prunes `hono/combine`, `hono/http-exception`, and `hono/cookie` imports completely.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 100% `__PyrisContext` elimination and import pruning across predicate/static/nested `except()`, pre-`next()` `c.header`/`setCookie`, early `c.json`/`HTTPException` guards, post-`next()` `c.header`, 404, and `HEAD`) in `tests/e2e/combine-except.test.ts` and compiler integration test `except_custom_mw_with_pre_headers_setcookie_and_early_guard_fuses_zero_context` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.83] - 2026-12-31

### Added
- **Zero-Context AOT fusion for dynamic `c.redirect(location, status?)` with preceding headers, cookies, middlewares, control flow, and guards (`codegen/inliner_resp.rs`, `codegen/dispatch_return.rs`, `codegen/dispatch_chain.rs`, `codegen/inliner.rs`, `codegen/inliner_lift_cf.rs`, `codegen/inliner_types.rs`, `codegen/analysis_prune.rs`)**:
  - Unlocked full Zero-Context AOT fusion for dynamic `c.redirect(dynUrl, status?)` and `c.redirect(staticUrl, dynStatus)` combined with preceding `c.header(...)`, `setCookie(...)` / multiple `Set-Cookie` headers, `new URL(...)` objects, `HEAD`, control-flow branches (`if`/`else`, `switch`, loops, `try`/`catch`), `zValidator` hooks, custom middleware early-return guards, `app.onError`, and fused middlewares (`poweredBy()`, `secureHeaders()`, `cors()`, `requestId()`, custom pre/post-`next()` middlewares).
  - Stripped preceding static `"location"` headers in `inliner_resp.rs` and appended the redirect `location` setter after preceding dynamic headers in `build_inlined_return_stmt` (`dispatch_return.rs`) unless a post-`next()` middleware explicitly sets or deletes `location`, matching live `hono@5.0.0` override precedence while preserving a `null` HTTP body and zero overhead on simple middleware-free redirects.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 45 assertions across `poweredBy`/`secureHeaders`/`cors`/`requestId`/custom guard/`c.header`/`setCookie`/dynamic `Location` override/dynamic status/`new URL(...)`/branching/`HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `redirect_dynamic_fuses_with_middlewares_headers_and_post_location_override` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.82] - 2026-12-31

### Testing
- **Periodic `@yusaburi` mutation & `< 2,500`-line audit across `codegen/inliner_resp.rs` and `codegen/dispatch_return.rs`**:
  - Audited `385/385` repository test oracles (`0` weak, `0` hollow) and verified all `codegen/*.rs` modules remain strictly under `2,500` lines (largest: `inliner.rs` at `2,199` lines; `@karikomi` `0` dead symbols, `0` structural clones).
  - Raised surgical micro-mutation kill rate from `20/24 (83.3%)` to **`24/24 (100.0% raw / 100.0% effective, 0 equivalent waivers)`** (seismic gate `verify --require-shake --min-score 80.0` PASS) by tightening `header_record_array_values_emit_multi_headers_and_fold_static_zero_context` to verify index-0 `headers.set("set-cookie", ...)` clearing semantics (`mut-004` at `inliner_resp.rs:107`) and adding `inline_throw_on_error_tdz_err_identifier_boundary_detection` covering non-zero-index `err` ternary rethrow TDZ IIFE wrapping and `_err`/`$err` identifier boundary checks (`mut-003`, `mut-007`, `mut-019` at `dispatch_return.rs:278,281`) in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.81] - 2026-12-31

### Fixed
- **Hono v5 `HeaderRecord` (`Record<string, string | string[]>`) array-valued header expansion in `c.text`, `c.json`, `c.html`, `c.body`, and `c.newResponse` (`codegen/inliner_resp.rs`, `codegen/dispatch_return.rs`)**:
  - Fixed a live Hono v5 compatibility bug where 3rd-argument `HeaderRecord` entries with `string[]` values (e.g., `c.text("ok", 200, { "Set-Cookie": ["a=1", "b=" + dyn], "X-Multi": ["v1", "v2"] })`) were coerced via `Array.prototype.toString()` (`"a=1,b=9"` / `"v1,v2"`) by `headers.set(...)` instead of emitting multiple `Set-Cookie` headers and `", "`-joined multi-value headers.
  - Added `parse_header_record_object_expr` in `codegen/inliner_resp.rs` matching Hono v5's exact 3rd-argument `HeaderRecord` semantics: all-static `Set-Cookie` arrays fold into compile-time `__HDR_N` pools with zero runtime overhead when no prior dynamic headers collide, all-static non-`Set-Cookie` arrays fold into `", "`-joined static headers, dynamic arrays unroll into `set` (clearing prior values, including prior `c.header("Set-Cookie", ...)`) followed by `append`, empty arrays `[]` delete any preceding header value, `undefined` entries are skipped without clearing prior values, and spread elements fall back safely.
  - Added a runtime `Array.isArray(...)` guard in `wrap_return_with_dyn_headers` (`codegen/dispatch_return.rs`) for non-literal dynamic `HeaderRecord` variables (e.g., `const cookies = [...]; return c.newResponse("raw", 200, { "Set-Cookie": cookies })`) while keeping Web Standards 2nd-argument `ResponseOrInit` `{ headers }` unchanged.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 26 assertions across static/dynamic `Set-Cookie` & multi-value arrays, preceding static/dynamic `c.header()` overrides, empty-array deletion, variable-backed arrays, `c.text`/`c.json`/`c.html`/`c.body`/`c.newResponse`, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `header_record_array_values_emit_multi_headers_and_fold_static_zero_context` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.80] - 2026-12-31

### Added
- **Zero-Context AOT fusion for Web Standards `HeadersInit` (tuple arrays `[[k, v], ...]` and `new Headers(init?)`) and dynamic `status`/`headers` across `new Response`, `Response.json`, `HTTPException({ res })`, and `c.text`/`c.json` init (`codegen/inliner_resp.rs`)**:
  - Added `parse_headers_init_expr` in `codegen/inliner_resp.rs` supporting all three Web Standards `HeadersInit` forms: object literals (`{ k: v }`), tuple arrays (`[[k, v], ...]`), and `new Headers()` / `new Headers(init)`. Unique static entries (and all-static `Set-Cookie` entries) fold into compile-time `__HDR_N` pools with zero runtime overhead, while duplicate keys (preserving Web Standards comma-joining) and mixed static/dynamic entries emit into `dyn_headers` with `append = true` to guarantee exact insertion order.
  - Upgraded `new Response(body?, init?)` and `Response.json(data, init?)` route-handler lowering from `parse_static_response_init` (removed as dead code) to `parse_response_init_expr`, unlocking dynamic `status`, dynamic `headers`, tuple-array headers, and `new Headers(...)` with 0 B bloat on unused apps while preserving safe fallback for opaque `new Headers(var)` expressions.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 36 assertions across custom middleware guards with `new Headers(...)` in `HTTPException({ res })`, dynamic-status/tuple-array `new Response` with duplicate headers and mixed static/dynamic `Set-Cookie`, `new Headers()` / `new Headers({...})`, `HTTPException` with tuple-array `Response.json` + preceding `c.header()`/`Set-Cookie`, `c.text` tuple-array init, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `headers_init_tuple_array_and_new_headers_fuse_zero_context` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.79] - 2026-12-31

### Added
- **Zero-Context AOT fusion for dynamic `res.headers` and dynamic `status` in `new HTTPException(statusExpr, { message?, res: new Response(...) | Response.json(...) })` with `hono/http-exception` import pruning (`codegen/inliner_resp.rs`, `codegen/dispatch_return.rs`)**:
  - Upgraded `parse_http_exception_res_expr` from static-only init parsing to `parse_response_init_expr`, enabling dynamic header values (query/header/path/local `const` expressions) in both `res: new Response(body?, { headers })` and `res: Response.json(data, { headers })`, while normalizing dynamic `Set-Cookie` entries to append (`append = true`) and preserving `Response.json`'s default `content-type: application/json;charset=utf-8` unless overridden.
  - Extended `parse_http_exception_throw` to lower dynamic `status` expressions (unwrapping TypeScript assertions like `code as any` with `((expr) ?? 500)` fallback matching Hono v5's `HTTPException` default) into `InlineResponse.status_expr`, and updated `merge_preceding_headers_into_http_exception` so dynamic `res.headers` override colliding preceding `c.header(...)` keys while preserving `Set-Cookie` appends.
  - Fixed `emit_custom_guard_return` (`codegen/dispatch_return.rs`) to rewrite `__PYRIS_MW_` local variable prefixes inside `dyn_headers` keys and values, eliminating `ReferenceError` when custom middleware early-return guards reference local `const` bindings inside dynamic response headers.
  - Preserves soundness by falling back safely whenever `res`'s init object carries a dynamic `status` expression (which `HTTPException` ignores, preventing side-effect drops).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 36 assertions across custom middleware guards with local `const` headers, dynamic `Response.json`/`new Response` headers with preceding `c.header()`/`Set-Cookie`, dynamic `status` with `res` and `message`, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `http_exception_dynamic_res_headers_and_status_fuses_zero_context` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.78] - 2026-12-31

### Testing
- **Periodic `@yusaburi` mutation & `< 2,500`-line audit across `codegen/dispatch_404.rs`, `codegen/dispatch_inlined_steps.rs`, and `codegen/inliner_resp.rs`**:
  - Audited `381/381` Rust test oracles (`0` weak, `0` hollow) and verified all `codegen/*.rs` modules remain strictly under `2,500` lines (largest: `inliner.rs` at `2,199` lines; `@karikomi` `0` dead symbols, `0` structural clones).
  - Raised surgical micro-mutation kill rate from `19/24 (79.2%)` to **`23/24 (95.8% raw / 100.0% effective)`** (1 line-grounded equivalent mutant `mut-018` backed by reflexivity of `is_nested_mw_path` at `analysis_404.rs:502`, seismic gate `verify --require-shake --min-score 80.0` PASS) by adding boundary unit test `custom_post_uses_set_res_detects_try_catch_and_finally_independently` in `codegen/dispatch_inlined_steps.rs` and 3 compiler integration boundary tests in `crates/pyris-compiler/tests/yusaburi_c80_dispatch_404.rs` (dynamic fallback scoped-middleware exclusion, strictly nested unfused 404 `if`-chain emission, and scoped `logger()` 404 prefix gating).

## [1.1.77] - 2026-12-31

### Added
- **Zero-Context AOT fusion for `new HTTPException(status, { res: new Response(...) | Response.json(...) })` with `hono/http-exception` import pruning (`codegen/inliner_resp.rs`, `codegen/inliner_types.rs`, `codegen/inliner.rs`)**:
  - Extended `parse_http_exception_throw` with `parse_http_exception_res_expr` to AOT-lower `res: new Response(body?, init?)` and `res: Response.json(data, init?)` inside `throw new HTTPException(status, { res })` directly into Zero-Context `InlineKind::Body` responses (preserving `HTTPException`'s `status` override over `res.status`, `Response.json`'s default `content-type: application/json;charset=utf-8` unless explicitly overridden, and `hono/http-exception` import pruning with 0 B bloat on unused apps).
  - Added `merge_preceding_headers_into_http_exception` across both route-handler throws (`parse_throw_stmt`, including all terminal `final_throw_res` sites with dynamic headers) and custom middleware / `hono/combine` `except()` early-return guards (`parse_mw_guard_response`), ensuring `res.headers` overrides colliding preceding `c.header(...)` keys (static and dynamic) while `Set-Cookie` appends identically to Hono v5's `c.newResponse(res.body, res)`.
  - Preserves soundness by falling back to `__PyrisContext` when `res` is an opaque expression (e.g. a helper call or dynamic `Headers`) or when `message` carries non-pure side effects alongside `res`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 39 assertions across `Response.json`, `new Response`, empty `new Response()`, dynamic header overrides, appended `Set-Cookie`, custom middleware guards, `hono/combine` `except()`, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `http_exception_with_res_response_fuses_zero_context_and_prunes_import` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.76] - 2026-12-31

### Fixed
- **Hono v5 `HTTPException` header preservation & `Content-Type` parity across Zero-Context and `__PyrisContext` fallback (`codegen/inliner_resp.rs`, `codegen/inliner.rs`, `codegen/inliner_lift_cf.rs`, `codegen/mod.rs`, `codegen/analysis.rs`)**:
  - Changed `parse_http_exception_throw` from `InlineKind::Text` to `InlineKind::Body` so Zero-Context `HTTPException` responses no longer inject a spurious `content-type: text/plain; charset=UTF-8` header when middleware or route headers are present, matching Hono v5's `HTTPException.getResponse()` + `c.newResponse(res.body, res)` semantics.
  - Threaded preceding static `extra_headers` (`c.header(...)` / `Set-Cookie`) and dynamic `dyn_headers` through `parse_throw_stmt` across all route-handler throw sites (terminal throws, early-return `if`, `if/else`, `switch`, `try/catch`, and loops), preserving every preceding header on Zero-Context `HTTPException` throws with 0 B bloat on unused apps.
  - Updated fallback default `__pyris_on_error` (`codegen/mod.rs`) to merge context headers via `c.newResponse(__r.body, __r)` (and enabled `ctx_new_response` in `codegen/analysis.rs` when no custom `app.onError` is registered), fixing header loss on custom `HTTPException({ res })` and rethrown `HTTPException` in `__PyrisContext` routes.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 57 assertions across Zero-Context static/dynamic headers, explicit `Content-Type`, appended `Set-Cookie`, `switch`/`if-else`/loop throws, custom middleware guards, `HEAD`, and `__PyrisContext` fallback `res`/rethrow) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `http_exception_preserves_headers_and_omits_spurious_content_type` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.75] - 2026-12-31

### Added
- **Zero-Context AOT fusion for `c.req.valid("<target>")` inside custom middlewares and `hono/combine` `except()` predicates (`codegen/inliner_placeholder.rs`, `codegen/inliner_ctx.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_inlined.rs`, `codegen/middleware_types.rs`)**:
  - Added deferred validated-payload placeholders (`MW_VALID_PLACEHOLDER_PREFIX` / `MW_VALID_SENTINEL_PREFIX`) resolved in `try_inline_chain` whenever a preceding `@hono/zod-validator` (`zValidator`), `hono/validator` (`validator`), or Hono v5 `defineHandler` Form 2 populated that target (`json`, `query`, `param`, `header`, `cookie`, `form`), enabling Zero-Context fusion across pre-`next()` / post-`next()` custom middlewares, early-return guards, `c.set()` promotion, and `hono/combine` `except()` predicates/bodies with 0 B bloat on unused apps.
  - Automatically hoists `let __pyris_valid_<target>;` out of `async_guards` into `hoisted_let_decls` when post-`next()` custom middleware steps reference a validated payload, preserving lexical scope across the `.then(...)` post-middleware continuation.
  - Preserves soundness by falling back to `__PyrisContext` whenever `c.req.valid("<target>")` is read without a preceding validator for that target (including pre-validator middlewares) or inside an official middleware `skip_cond`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 60 assertions across `zValidator("json")`, `validator("query")`, `defineHandler` Form 2, pre/post-`next()` custom middlewares, early-return `403` guard, `c.set()` promotion, `hono/combine` `except()`, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `c_req_valid_in_middlewares_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.74] - 2026-12-31

### Changed
- **Preventive `< 2,500`-line codegen modularization (`codegen/dispatch_404.rs`, `codegen/dispatch_inlined_steps.rs`, `codegen/dispatch.rs`, `codegen/dispatch_inlined.rs`, `codegen/mod.rs`)**:
  - Extracted hybrid dynamic fallback, `OPTIONS` preflight, and 404 middleware fusion assembly (`emit_404_and_fallback`) from `codegen/dispatch.rs` (`2,348 → 590` lines) into `codegen/dispatch_404.rs` (`1,813` lines).
  - Extracted inlined step flattening (`emit_inlined_steps`) and custom post-middleware JS emission (`custom_post_uses_set_res`, `emit_custom_post_steps_js`) from `codegen/dispatch_inlined.rs` (`2,322 → 1,933` lines) into `codegen/dispatch_inlined_steps.rs` (`399` lines), bringing the largest `codegen/*.rs` module down to `2,162` lines (`inliner.rs`) with `0` dead symbols and `0` structural clones.

### Testing
- **Periodic `@yusaburi` seismic mutation-testing audit (`codegen/middleware_official.rs`, `codegen/analysis_404.rs`, `codegen/middleware_types.rs`)**:
  - Hardened mutation kill coverage from `18/23 (78.3%)` (5 survivors) to **`23/23 (100.0%)`** (`0` survivors, `374/374` strong Rust tests, `0` weak / `0` hollow) by adding targeted boundary tests for `is_nested_mw_path`, `find_disjoint_fusable_404_mws` missing-handler-code rejection, `CustomMwStep::collect_set_var_keys`, `CustomMwStep::check_guard_consts`, and compiler integration tests in `crates/pyris-compiler/tests/yusaburi_c76_codegen_mw.rs`.

## [1.1.73] - 2026-12-31

### Added
- **Zero-Context AOT fusion for `hono/route` (`routePath`, `baseRoutePath`, `basePath`) inside custom middlewares and `hono/combine` `except()` predicates (`codegen/inliner_placeholder.rs`, `codegen/inliner_ctx.rs`, `codegen/middleware_types.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_not_found.rs`)**:
  - Added deferred middleware route-metadata placeholders (`MW_ROUTE_PATH_PLACEHOLDER`, `MW_BASE_ROUTE_PATH_PLACEHOLDER`, `MW_BASE_PATH_PLACEHOLDER`) resolved per-middleware from `OfficialMwBindings::handler_route_meta` in both `try_inline_chain` and `prepare_mws_for_404` (including `custom_steps_skip_cond` on 404 paths), folding `routePath(c)`, `routePath(c, c.req.routeIndex)`, `baseRoutePath(c)`, and static `basePath(c)` to compile-time string literals across pre/post-`next()` custom middlewares, early-return guards, `app.route()` + `.basePath()` sub-apps, and `hono/combine` `except()` predicates, while pruning the `hono/route` import with 0 B bloat on unused apps.
  - Preserves soundness via `StaticHeaderMw::has_unresolved_route_placeholders()` by safely falling back to `__PyrisContext` when `basePath(c)` is called under a dynamic `basePath` containing `:` or `*`, when `routePath`/`baseRoutePath`/`basePath` takes a non-self 2nd index argument (e.g. `-1`), or when `matchedRoutes(c)` is called inside a middleware.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 125 assertions across pre/post-`next()` middlewares, early-return `403` guards, `app.route("/shop", new Hono().basePath("/v1"))` sub-app middlewares, `hono/combine` `except()` predicates, `HEAD`, and 404) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `hono_route_helpers_in_middlewares_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.72] - 2026-12-31

### Added
- **Zero-Context AOT fusion for custom `app.notFound(...)` (including dynamic `c.header(...)`) across middleware guards, `hono/combine`, `hono/ssg`, and routes (`codegen/middleware_bindings.rs`, `codegen/inliner_types.rs`, `codegen/inliner_resp.rs`, `codegen/analysis_prune.rs`, `codegen/middleware_custom.rs`, `codegen/dispatch.rs`, `codegen/analysis.rs`)**:
  - Threaded `inlined_not_found: Option<InlineResponse>` through `OfficialMwBindings` into `parse_mw_guard_response` and `extract_ssg_middleware` (`ssg_not_found_response_for`), enabling Zero-Context fusion for `return c.notFound()` inside custom pre-`next()` middleware guards, `hono/combine` `except()`/`some()` wrappers, `@hono/zod-validator` custom hooks, and `hono/ssg` `disableSSG()`/`onlySSG()` (and unblocking `ssgParams(...)`) when a custom `app.notFound(...)` is registered.
  - Enabled dynamic `c.header(...)` (`dyn_headers`) inside custom `app.notFound(...)` for explicit `c.notFound()` calls across routes and middleware guards while preserving safe `__PyrisContext` fallbacks for async `app.notFound`, stepped/branching `app.notFound`, and `c.req.routeIndex`-dependent `app.notFound` inside middleware guards, with 0 B bloat on unused apps.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 133 assertions across custom pre/post middlewares, early-return `c.notFound()` guards with static & dynamic pre-headers, `hono/combine` `except()`, `hono/ssg` `disableSSG()`/`onlySSG()`, explicit route `c.notFound()`, 404, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_not_found_in_middleware_guards_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.71] - 2026-12-31

### Added
- **Zero-Context AOT fusion for `c.error` across `app.onError`, routes, pre-`next()` middlewares, `hono/combine` predicates, and `app.notFound` (`codegen/inliner_types.rs`, `codegen/inliner_ctx.rs`, `codegen/inliner.rs`, `codegen/inliner_mw.rs`, `codegen/dispatch_chain.rs`, `codegen/middleware_custom.rs`, `codegen/analysis_prune.rs`)**:
  - Added compile-time `error_expr: Option<&'a str>` on `InlineCtx` so `c.error` rewrites to `err` inside `app.onError` (including custom error parameter names like `(e, c) => ...` via single-statement `const {err_name} = err;` preamble-to-step promotion in `can_inline_on_error`), and folds statically to `undefined` inside route handlers, pre-`next()` custom middlewares, early-return guards, `hono/combine` predicates, official middleware callbacks, and `app.notFound` (both 404 dispatch and explicit `c.notFound()`), with 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` when `c.error` is read inside post-`next()` custom middlewares (where a downstream error may have been caught and attached to `c.error`), inside `catch` of a `try { await next(); } catch` wrapper, or when mutated (`c.error = ...`).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, across `/ok`, `HEAD /ok`, early-return guard `403`, `hono/combine` `except()`, thrown `Error` / `HTTPException` in `app.onError`, explicit `c.notFound()`, 404, and `HEAD` 404) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `c_error_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Fixed
- **Preserve preceding dynamic pre-`next()` headers on custom middleware early-return guards (`codegen/inliner_types.rs`, `codegen/middleware_custom.rs`, `codegen/middleware_custom_ctrl.rs`, `codegen/zod_validator.rs`)**:
  - Propagated `pre_cond.pre_dyn` into `parse_mw_guard_response` and prepended it to `res.dyn_headers` for both `return` and `throw new HTTPException(...)` guards so dynamic `c.header(...)` calls set before an early-return guard are preserved identically to Hono v5.

## [1.1.70] - 2026-12-31

### Changed
- **Preventive `< 2,500`-line codegen module splits (`codegen/middleware_fusion.rs`, `codegen/middleware_official.rs`, `codegen/analysis.rs`, `codegen/analysis_404.rs`, `codegen/mod.rs`)**:
  - Extracted official Hono built-in middleware factory extractors from `codegen/middleware_fusion.rs` (`2,430 → 762` lines) into `codegen/middleware_official.rs` (`1,688` lines).
  - Extracted 404 middleware fusion & disjoint 404 planning (`can_fuse_404_middlewares`, `Disjoint404Plan`, `is_nested_mw_path`, `find_disjoint_fusable_404_mws`) from `codegen/analysis.rs` (`2,386 → 1,642` lines) into `codegen/analysis_404.rs` (`763` lines), keeping all `codegen/*.rs` modules below the `2,500`-line cap (max `2,347` lines in `dispatch.rs`, `0` dead symbols, `0` clone groups).

### Testing
- **Periodic seismic mutation-testing audit (`crates/pyris-compiler/tests/yusaburi_inliner_helpers.rs`)**:
  - Audited `codegen/middleware_custom_ctrl.rs`, `codegen/inliner_lift_cf.rs`, and `codegen/inliner_types.rs` (24 stratified micro-mutants) and added 4 targeted boundary tests covering pre-`next()` single-statement/empty-block guards, reserved runtime identifier shadowing (`request`), returning `try/catch` local `HTTPException` interception, and `IfBranch` alternate-branch 404 bailout under `trimTrailingSlash()`, raising mutation kill rate from `19/24 (79.2%)` to `23/24 (95.8% raw)` / `100.0%` effective (`0` hollow tests, `0` unwaived survivors, `1` grounded equivalent mutant at `inliner_lift_cf.rs:202`).

## [1.1.69] - 2026-12-31

### Added
- **Zero-Context AOT fusion for `c.finalized` across routes, custom middlewares, `hono/combine` predicates, and `app.notFound` (`codegen/inliner_types.rs`, `codegen/inliner_ctx.rs`, `codegen/inliner.rs`, `codegen/inliner_mw.rs`, `codegen/dispatch_chain.rs`, `codegen/middleware_custom.rs`)**:
  - Added compile-time `finalized: Option<bool>` state on `InlineCtx` so `c.finalized` folds statically to `false` in pre-`next()` middlewares, early-return guards, `hono/combine` predicates, official middleware callbacks, route handlers, and `app.notFound` (both 404 dispatch and explicit `c.notFound()`), and to `true` in post-`next()` middlewares (preserving Hono v5's invariant that `c.finalized` remains `true` even after `c.res = undefined`), with 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` when `c.finalized` is read inside `app.onError` (where pre- vs. post-`next()` throw state varies), inside `catch` of a `try { await next(); } catch` wrapper, or when assigned (`c.finalized = ...`).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 49 assertions across pre/post-`next()` middlewares, early-return guard, `hono/combine` `except()`, multi-handler routes, post-`next()` `c.res = undefined`, explicit `c.notFound()`, 404, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `c_finalized_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Fixed
- **HEAD body stripping on Zero-Context 404 / custom `app.notFound` responses (`codegen/dispatch_not_found.rs`, `codegen/dispatch.rs`)**:
  - Propagated `head_aware` (`has_get && !has_head`) into `emit_unified_404_middlewares` and standalone inlined `app.notFound` so `HEAD` requests hitting 404 or custom `notFound` handlers strip the response body identically to Hono v5.

## [1.1.68] - 2026-12-31

### Added
- **Zero-Context AOT fusion for `hono/cookie` `await setSignedCookie(c, name, value, secret, opt?)` across custom middlewares and route loops (`codegen/inliner_cookie.rs`, `codegen/inliner.rs`, `codegen/middleware_fusion.rs`, `codegen/middleware_custom_ctrl.rs`, `codegen/middleware_custom.rs`, `codegen/inliner_loop_ctx.rs`)**:
  - Extracted shared `parse_signed_cookie_mutation_call` in `codegen/inliner_cookie.rs` (also reused by top-level route handlers in `codegen/inliner.rs`) and wired `await setSignedCookie(...)` into custom pre-`next()` middlewares (top-level via hoisted `const __pyris_sc___PYRIS_MW_{n} = await __pyris_sign_cookie(...)` + `pre_dyn`, and `if`/`switch`/`try` control flow via `pre_cond.push_header`), custom post-`next()` middlewares (top-level, `if`/`else`, `switch`, `try`/`catch`/`finally`, and loops via async `CustomPostStep::SetHeader`), and route-handler non-returning loops & labeled blocks (`inliner_loop_ctx.rs` via `state.alloc_append_header_var("set-cookie")`), preserving `getSignedCookie` interoperability, automatic `hono/cookie` import pruning, and 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` for dynamic cookie names, pre-`next()` early guards or loops, dynamic `expires` options, and unawaited calls.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 31 assertions across pre-`next()` top-level and `if`/`switch`/`try`, post-`next()`, route `for..of` loops, `getSignedCookie`, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `signed_cookie_middleware_and_loop_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.67] - 2026-12-31

### Added
- **Zero-Context AOT fusion for `c.req.routeIndex` across routes, middlewares, `hono/route` helpers, and `notFound` (`codegen/inliner_types.rs`, `codegen/inliner_ctx.rs`, `codegen/inliner_placeholder.rs`, `codegen/inliner_mw.rs`, `codegen/inliner.rs`, `codegen/inliner_resp.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_not_found.rs`, `codegen/analysis.rs`, `codegen/analysis_prune.rs`, `codegen/middleware_bindings.rs`, `codegen/runtime_mw.rs`)**:
  - Added compile-time `RouteIndexMode` (`None` / `Exact(usize)` / `Placeholder`) and per-middleware `__PYRIS_MW_ROUTE_IDX__` resolution so `c.req.routeIndex` folds directly to its exact Hono v5 `matchedRoutes` integer index across route handlers, custom pre-`next()` and post-`next()` middlewares (preserving Hono v5's `.finally()` restoration semantics), multi-handler routes, same-path `next()` fallthrough routes, `app.notFound(...)` (both 404 dispatch and explicit `c.notFound()`), and `hono/route` `routePath(c, c.req.routeIndex)` / `baseRoutePath(c, c.req.routeIndex)` / `basePath(c, c.req.routeIndex)` with automatic `hono/route` import pruning and 0 B bloat on unused apps.
  - Added `__PyrisRequest` fallback initialization (`this.routeIndex = 0;` under `req_route_meta`) and guarded `hono/combine` (`except()`/`every()`) and `defineHandler` Form 2 chains where registered slot counts differ so those cases safely fall back to `__PyrisContext`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 59 assertions across pre/post-`next()` middlewares, multi-handler, same-path fallthrough, `hono/route`, explicit `c.notFound()`, 404, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `route_index_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.66] - 2026-12-31

### Changed
- **Preventive `< 2,500`-line module cap splits for `codegen/middleware_custom.rs` and `codegen/inliner_lift.rs` (`codegen/middleware_custom_ctrl.rs`, `codegen/inliner_lift_cf.rs`, `codegen/mod.rs`)**:
  - Extracted `PreCondHeaders` and custom pre/post-`next()` control-flow parsers (`parse_custom_pre_*`, `parse_custom_switch_*`, `parse_custom_loop_*`, `parse_custom_post_switch_stmt`, `parse_custom_post_loop_stmt`) from `codegen/middleware_custom.rs` (`2,470 → 1,155` lines) into `codegen/middleware_custom_ctrl.rs` (`1,329` lines), re-exported through `middleware_custom.rs`.
  - Extracted route-handler loop and returning control-flow lifting helpers (`rewrite_loop_expr`, `parse_route_loop_*`, `parse_loop_branch_terminal`, `lift_control_flow_body_stmt`, `lift_returning_{loop,if,switch,try,block}_stmt`) from `codegen/inliner_lift.rs` (`2,421 → 1,406` lines) into `codegen/inliner_lift_cf.rs` (`1,030` lines), re-exported through `inliner_lift.rs`.

### Testing
- **Periodic `@yusaburi` seismic mutation-testing audit across `codegen/inliner_loop_ctx.rs`, `codegen/middleware_combine.rs`, and `codegen/middleware_bindings.rs` (`crates/pyris-compiler/tests/yusaburi_inliner_helpers.rs`)**:
  - Added boundary oracle tests `nested_two_arg_except_middleware_eliminates_context` (nested 2-arg predicate `except()` wrapping `every()`) and `loop_ctx_set_distinct_keys_allocate_separate_vars` (distinct hoisted `__pyris_cvN` bindings for multiple `c.set()` keys in route loops), driving `@yusaburi` kill score from `22/24 (91.7%)` to `24/24 (100.0%)` with `357/357` strong Rust tests (`0` weak, `0` hollow) and `0` dead symbols / `0` clones via `@karikomi`.

## [1.1.65] - 2026-12-31

### Added
- **Zero-Context AOT fusion for route-handler non-returning loops (`for`, `for..of`, `for..in`, `while`, `do..while`) and labeled statements (`label: { ... }` / `label: for/while/...`) mutating `c.header(...)` (overwrite & `{ append: true }`), `c.status(...)`, `c.set(...)`, `setCookie(...)`, or `deleteCookie(...)` (`codegen/inliner_loop_ctx.rs`, `codegen/inliner.rs`, `codegen/dispatch_return.rs`, `codegen/mod.rs`)**:
  - Added dedicated transactional submodule `codegen/inliner_loop_ctx.rs` with hoisted mutable status (`__pyris_stN`), overwrite headers (`__pyris_chdN`, promoting prior static `extra_headers`), per-key append arrays (`const __pyris_chaN = []` for multi-iteration `{ append: true }` headers and `setCookie`/`deleteCookie`), and `c.set()` variables (`__pyris_cvN`), preserving nested `if`/`else`/`switch`/`try`/loops/`break`/`continue` semantics, `poweredBy()` merging, `HEAD` body stripping, and `hono/cookie` import pruning at 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` for `"content-type"`, `undefined`/`void 0` header deletion, dynamic header keys, same-key append+overwrite conflicts, and `c.set()` keys read via `c.get`/`c.var` inside the same loop/labeled statement.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 83 assertions across 0-iteration and multi-iteration `for..of`, `while`/`do..while`, `labeled` block/loop `break`, `setCookie`/`deleteCookie`, `poweredBy()`, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `route_loop_and_labeled_ctx_mutations_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.64] - 2026-12-31

### Added
- **Zero-Context AOT fusion for conditional `c.header(k, v)`, `setCookie(c, ...)`, and `deleteCookie(c, ...)` inside custom pre-`next()` middleware control flow (`codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_not_found.rs`)**:
  - Added `PreCondHeaders` hoisting (`let __pyris_chd___PYRIS_MW_{idx}` bindings, promoting prior static `pre` or dynamic `pre_dyn` values into initializers) across custom pre-`next()` `if`/`else if`/`else`, `switch`, `try`/`catch`/`finally`, and loops (`for`/`for..of`/`for..in`/`while`/`do..while`), with automatic `hono/cookie` import pruning and 0 B bloat on unused apps.
  - Preserves exact Hono v5 header override and `Set-Cookie` ordering across chained pre-`next()` middlewares, route handlers (`dispatch_chain.rs`), and 404 responses (`dispatch_not_found.rs`), while safely falling back to `__PyrisContext` for `"content-type"`, `undefined`/`void 0` deletion, loop `setCookie`/`deleteCookie`/`Set-Cookie`, and pre-`next()` early-return/throw guard combinations.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 83 assertions across `if`/`else`, `switch`, `try`/`catch`, loops, chained overrides, 404, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_pre_next_conditional_header_and_cookie_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.63] - 2026-12-30

### Added
- **Zero-Context AOT fusion for `hono/cookie` `setCookie(c, name, value, opt?)` and `deleteCookie(c, name, opt?)` in custom pre-`next()` and post-`next()` middlewares (`codegen/inliner_cookie.rs`, `codegen/middleware_fusion.rs`, `codegen/middleware_custom.rs`, `codegen/middleware_types.rs`, `codegen/dispatch_chain.rs`)**:
  - Extracted shared `parse_cookie_mutation_call` (`ParsedCookieCall::Static` / `Dynamic`) in `codegen/inliner_cookie.rs` and wired it into both custom pre-`next()` middleware fusion (`middleware_fusion.rs`, emitting ordered `pre_dyn` `Set-Cookie` appends) and custom post-`next()` middleware statement fusion (`middleware_custom.rs`, covering top-level, `if`/`else`, `switch`, loops, and `try`/`catch`/`finally`), with automatic `hono/cookie` import pruning and 0 B bloat on unused apps.
  - Preserves exact Hono v5 `Set-Cookie` ordering across pre-`next()` middleware, static route-handler `setCookie` (`extra_headers` promotion in `dispatch_chain.rs`), dynamic route-handler `Set-Cookie`, and post-`next()` middleware, while safely falling back to `__PyrisContext` when a pre-`next()` middleware combines `setCookie`/`deleteCookie` with an early-return/throw guard (`CustomMwStep::has_any_guard`), dynamic cookie names, or unsupported runtime options.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 38 assertions across pre/post-`next()` static & dynamic cookies, `getCookie`, `poweredBy()`, and `HEAD`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_middleware_set_delete_cookie_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.62] - 2026-12-30

### Changed
- **Preventive `< 2,500`-line module cap splits for `codegen/inliner.rs` and `codegen/runtime.rs` (`codegen/inliner_types.rs`, `codegen/runtime_mw.rs`, `codegen/mod.rs`)**:
  - Extracted core inliner IR types (`InlineCtx`, `InlineKind`, `EarlyReturn`, `InlinedStep`, `InlineResponse`) and pure AST query helpers (`collect_proxy_init_replacements`, `parse_mw_guard_response`, `steps_have_early_return`, `steps_definitely_terminate`, `steps_any_response`, `contains_throw`, `is_safe_binding_pattern`) from `codegen/inliner.rs` (`2,493 → 2,101` lines) into `codegen/inliner_types.rs` (`410` lines).
  - Extracted middleware & fallback runtime helpers (ETag, compress, cache, JWT/JWK, CORS, mount, `DYNAMIC_FALLBACK_RUNTIME_JS`) from `codegen/runtime.rs` (`2,491 → 1,240` lines) into `codegen/runtime_mw.rs` (`1,260` lines).

### Added
- **Seismic mutation-testing coverage (`@yusaburi`) for `codegen/inliner_cookie.rs`, `codegen/inliner_jsx.rs`, and `codegen/inliner_placeholder.rs` (`11/24 = 45.8% → 22/24 = 91.7%` raw kill rate, `100.0%` effective with 2 line-grounded equivalent invariants, `352/352` Rust strong tests, `0` hollow / `0` weak)**:
  - Added compiler integration suite `crates/pyris-compiler/tests/yusaburi_inliner_helpers.rs` (5 boundary oracle tests covering `maxAge: 0` / `maxAge: 34560000`, invalid cookie name separator fallback, `prefix: "host"` and `__Host-` path validation, boolean-literal header coalesce simplification, and binary-expression RHS `await` handling) plus targeted unit tests in `codegen/inliner_jsx.rs` and `codegen/inliner_placeholder.rs` guarding truncated `__pyris_hesc_dec`, multi-statement `__pyris_hmap`, malformed hex placeholders, trailing `===`, and `expr_has_await` binary expressions.

## [1.1.61] - 2026-12-30

### Added
- **Zero-Context AOT fusion for non-returning `switch`, lexical block `{ ... }`, and `try` / `catch` / `finally` statements mutating `c.header(...)`, `c.status(...)`, `c.set(...)`, `setCookie(...)`, or `deleteCookie(...)` (`codegen/inliner_lift.rs`, `codegen/inliner.rs`)**:
  - Extracted shared branch-lifting helpers (`LiftedCondBranch`, `lift_cond_branch_slice`, `hoist_cond_branch_mutations`) from `lift_conditional_ctx_if` and added `lift_conditional_ctx_switch` (supporting empty fall-through `case "a": case "b":` and block-scoped `case "c": { ... break; }`), `lift_conditional_ctx_block`, and `lift_conditional_ctx_try` with full `poweredBy()` middleware header merging, `HEAD` body stripping, and 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` on non-empty `switch` fall-through, `try` blocks with non-tail context mutations, cross-block `c.get`/`c.var` reads after earlier `c.set`, and earlier `append` headers followed by later non-append `set` or dynamic-key mutations.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 74 assertions across 3 routes) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `non_terminal_control_flow_ctx_mutations_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Fixed
- **Static `c.header(key, val)` followed by conditional override in `hoist_cond_branch_mutations` (`codegen/inliner_lift.rs`)**: Promoted prior static `extra_headers` entries into hoisted `let __pyris_chdN = <val>;` bindings and removed them from `extra_headers` whenever a subsequent conditional `if` / `switch` / `{ ... }` / `try` overrides the same header key, preventing downstream return-arg header filtering from dropping the conditional override.

## [1.1.60] - 2026-12-30

### Added
- **Zero-Context AOT fusion for labeled statements (`label: for/while/switch/{ ... }`) and labeled `break <label>` / `continue <label>` (`codegen/inliner.rs`, `codegen/inliner_lift.rs`, `codegen/dispatch_inlined.rs`, `codegen/inliner_placeholder.rs`, `codegen/analysis.rs`, `codegen/define_handler.rs`)**:
  - Added recursive `InlinedStep::Labeled { label, body }`, fast-path non-returning `Statement::LabeledStatement` lifting in `collect_stmt_ctx_replacements` / `lift_simple_block_stmt`, and labeled `break <label>;` / `continue <label>;` support inside `lift_control_flow_body_stmt` (allowing `continue <label>` only when labeling a loop or inside an enclosing loop) with full `c.var` promotion, `poweredBy()` header merging, `HEAD` body stripping, and `app.onError` `HTTPException` fusion at 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` on `var` declarations inside labeled blocks, `c.header()`/`c.status()` mutations inside labeled blocks, and terminal labeled statements that may exit via `break <label>`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 34 assertions across 2 routes) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `labeled_statement_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.59] - 2026-12-30

### Added
- **Zero-Context AOT fusion for lexical block scopes `{ ... }` (non-terminal, terminal, empty, and nested inside loops / `switch` / `if` / `try`) (`codegen/inliner.rs`, `codegen/inliner_lift.rs`, `codegen/dispatch_inlined.rs`, `codegen/inliner_placeholder.rs`, `codegen/analysis.rs`, `codegen/define_handler.rs`)**:
  - Added recursive `InlinedStep::Block(Vec<InlinedStep>)` and `lift_returning_block_stmt()` alongside the fast-path non-returning `Statement::BlockStatement` lifting in `lift_simple_block_stmt()`, preserving JS lexical scoping (`const`/`let` shadowing), outer `let` mutations, empty `{}` blocks, early `return c.*` / `throw new HTTPException(...)` (routed to fused `app.onError`), `c.var` promotion, `poweredBy()` middleware header merging, `HEAD` body stripping, and nested loop `break`/`continue` and `try`/`catch` exception boundaries with 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` on `var` declarations inside blocks, `c`-shadowing bindings, `c.header()`/`c.status()` mutations inside non-terminal blocks, and non-terminating terminal blocks.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 38 assertions across 3 routes) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `block_scope_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.58] - 2026-12-30

### Added
- **Seismic mutation-testing coverage (`@yusaburi`) & file-cap audit for `codegen/middleware_patterns.rs`, `codegen/inliner_resp.rs`, and `codegen/dispatch_chain.rs` (`19/23 = 82.6% → 22/23 = 95.7%` raw kill rate, `100.0%` effective with 1 line-grounded equivalent capacity-hint invariant at `dispatch_chain.rs:102`, `342/342` Rust strong tests, `0` hollow / `0` weak)**:
  - Added compiler integration suite `crates/pyris-compiler/tests/yusaburi_mw_patterns_dispatch.rs` with 3 targeted oracle tests guarding `is_safe_custom_mw_destructure_pattern` in `codegen/middleware_patterns.rs`:
    - `custom_mw_destructuring_shadowing_next_falls_back_safely` (verifies custom middleware destructuring that shadows the `next` parameter falls back safely to `__PyrisContext`).
    - `custom_mw_destructuring_shadowing_outer_binding_falls_back_safely` (verifies custom middleware destructuring that shadows an outer `c.set` / middleware binding falls back safely to `__PyrisContext`).
    - `custom_mw_destructuring_duplicate_binding_name_falls_back_safely` (verifies custom middleware destructuring with duplicate binding names falls back safely to `__PyrisContext`).
  - Audited single-file line-count caps across all `crates/pyris-compiler/src/codegen/*.rs` (`runtime.rs`: `2,491`, `analysis.rs`: `2,369`, all `< 2,500`) and verified zero dead code / zero structural clones via `@karikomi` (`64` modules, `59,034` SLOC, `dead=0`, `clones=0`).

## [1.1.57] - 2026-12-30

### Added
- **Zero-Context AOT fusion for multi-step `app.onError` handlers with `InlineKind::Throw` under static header middlewares (`codegen/analysis_prune.rs`, `codegen/analysis.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_return.rs`, `codegen/dispatch_inlined.rs`)**:
  - Removed the `oe.steps.is_empty()` restriction on `InlineKind::Throw` fusion under static header middlewares (`poweredBy()`, `secureHeaders()`, pre/post static `c.header()`) by emitting `emit_inlined_steps(&oe.steps, ...)` alongside the final return statement with full middleware header merging and `HEAD` body stripping.
  - Extended `can_inline_on_error()` to support custom error parameter names (e.g., `(e, c) => ...`, `(error, c) => ...`) via `const <err_name> = err;` aliasing as well as non-arrow `function(err, c) { ... }` expressions (safely rejecting `this`, `async`, generator, destructured error params, rethrows, and reserved identifier collisions).
  - Extracted `can_inline_not_found*` and `can_inline_on_error` into `codegen/analysis_prune.rs` (bringing `codegen/analysis.rs` down to `2,373` lines, well under the `2,500`-line cap).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 48 assertions across 4 routes) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `multi_step_on_error_throw_fusion_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Fixed
- **TDZ-safe `catch (err) { throw err; }` emission under fused `app.onError` (`codegen/dispatch_return.rs`)**: Switched from `{ const err = <expr>; ... }` to `return ((err) => { ... })(<expr>);` whenever the thrown expression references `err`, preventing `ReferenceError: Cannot access 'err' before initialization` while keeping zero-closure `{ const err = ...; ... }` for all other thrown expressions.
- **Complete runtime helper detection for multi-step `app.onError` and `app.notFound` (`codegen/analysis.rs`)**: Unified helper scanning via recursive `inline_response_contains_token()` and `steps_any_response()` so helpers used inside `steps` (`__pyris_jstr`, `__pyris_jnum`, `__pyris_jkv`, `__pyris_query`, `__JSON_200`, etc.) are always emitted.
- **Soundness guard for post-response middlewares with `throw` (`codegen/dispatch_chain.rs`)**: Separated post-response middlewares (`logger`, `timing`, `etag`, `compress`, `cache`, `custom_post_steps`) from static header middlewares so throwing routes wrapped in post-response middlewares always fall back safely to `__PyrisContext`.

## [1.1.56] - 2026-12-30

### Added
- **Zero-Context AOT fusion for `try` / `catch` / `finally` statements (terminal, non-terminal, and loop/switch/branch-nested) with early `return` / `throw` (`codegen/inliner.rs`, `codegen/inliner_lift.rs`, `codegen/dispatch_inlined.rs`, `codegen/inliner_placeholder.rs`, `codegen/analysis.rs`, `codegen/define_handler.rs`)**:
  - Added recursive `InlinedStep::TryBlock { try_body, catch, finally_body }`, `lift_returning_try_stmt()`, and `steps_definitely_terminate()` to fuse terminal `try`/`catch`/`finally` (including `finally`-only cleanup and `finally` return override), non-terminal `try`/`finally` with early `return` + fall-through mutations, and loop/switch/branch-nested `try`/`catch`/`finally` with `break`/`continue`/early `return` under Zero-Context with 0 B bloat on unused apps.
  - Preserves exact JS exception semantics by tracking `in_try_with_catch` so `throw` (including `throw new HTTPException(...)`) inside a `try` guarded by a `catch` emits a genuine JS `throw` caught by `catch` rather than short-circuiting to an early `Response`, while rethrows from `catch` still route cleanly to `app.onError`.
  - Preserves soundness by safely falling back to `__PyrisContext` on `c.header()`/`c.status()` mutations inside `try` or `finally`, `catch (c)` shadowing, `catch` destructuring patterns, `var` declarations inside `try`/`catch`/`finally`, and non-terminating terminal `try` statements.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 41 assertions across 5 routes) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `try_catch_finally_early_return_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.55] - 2026-12-30

### Added
- **Zero-Context AOT fusion for non-terminal `if` / `else if` / `else` statements with mixed early `return` / `throw` and fall-through mutations (`codegen/inliner.rs`, `codegen/inliner_lift.rs`, `codegen/dispatch_inlined.rs`, `codegen/inliner_placeholder.rs`, `codegen/analysis.rs`, `codegen/define_handler.rs`)**:
  - Added recursive `InlinedStep::IfBranch { test, consequent, alternate }` and `lift_returning_if_stmt()` (sharing `lift_control_flow_branch_steps()` with `lift_returning_switch_stmt()` for zero clones) to fuse non-terminal `if` / `else if` / `else` chains at route top level and nested inside loops and switches—supporting mixed early `return c.*` / `Response.*` / `throw new HTTPException(...)` branches alongside fall-through local `let` mutations, branch-local `c.header()` / `c.status()` / `c.set()` on straight-line terminal branches, `c.var` promotion, and fused middleware headers (`poweredBy()`) with `HEAD` stripping under Zero-Context with 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` on `var` declarations inside branches, `c.header()` / `c.status()` mutations on fall-through branches, `c`-shadowing bindings, and top-level `break` statements outside loops/switches.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 50 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `non_terminal_if_else_early_return_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.54] - 2026-12-30

### Added
- **Seismic mutation-testing coverage (`@yusaburi`) & architecture audit (`@mitori`) for `codegen/inliner_lift.rs`, `codegen/inliner.rs`, and `codegen/dispatch.rs` (`13/24 = 54.2% → 23/24 = 95.8%` raw kill rate, `100.0%` effective with 1 line-grounded equivalent invariant, `336/336` Rust strong tests + `94/94` E2E strong tests, `0` hollow / `0` weak)**:
  - Added compiler integration suite `crates/pyris-compiler/tests/yusaburi_inliner_dispatch.rs` with 9 targeted oracle tests covering:
    - `returning_for_loop_with_uninitialized_let_header_fuses_zero_context` (`inliner_lift.rs` uninitialized `let` loop header fusion).
    - `non_returning_for_of_identifier_target_allows_local_var_and_rejects_c_reassignment` (`inliner_lift.rs` `for..of` identifier target guard against reassigning `c`).
    - `proxy_init_does_not_rewrite_non_context_req_property_to_request` (`inliner.rs` `proxy()` init `req` rewriting guard).
    - `throw_route_under_request_id_middleware_falls_back_safely` (`inliner.rs` `InlineKind::Throw` detection under dynamic-header middleware).
    - `get_method_branch_is_ordered_before_alphabetically_earlier_methods` (`dispatch.rs` `GET` priority ordering ahead of `DELETE`).
    - `async_fallback_without_on_error_uses_pyris_err_not_on_error` (`dispatch.rs` `async_catch` fallback routing without `app.onError`).
    - `static_route_with_fused_middleware_keeps_mutable_let_pathname_for_decoding` (`dispatch.rs` mutable `let pathname` emission when URI decoding is required).
    - `two_static_get_and_all_routes_use_direct_if_instead_of_switch` (`dispatch.rs` 2-route `if` vs `switch` threshold).
    - `three_static_routes_emit_unique_switch_cases_without_duplicating_last_path` (`dispatch.rs` 3-route `switch` case uniqueness).

## [1.1.53] - 2026-12-30

### Added
- **Zero-Context AOT fusion for non-terminal `switch` statements with early `return` / `throw` and `break` / fall-through in route handlers (`codegen/inliner.rs`, `codegen/inliner_lift.rs`, `codegen/dispatch_inlined.rs`, `codegen/inliner_placeholder.rs`, `codegen/analysis.rs`, `codegen/define_handler.rs`)**:
  - Added recursive `InlinedStep::Switch { discriminant, cases }` and `lift_returning_switch_stmt()` (sharing `lift_control_flow_body_stmt()` with `lift_returning_loop_stmt()` for zero clones) to fuse non-terminal `switch` statements at route top level and inside loops—supporting `case` / `default`, empty fall-through cases, block-scoped `{ ... }` cases, unlabeled `break` (and `continue` inside enclosing loops), direct `return c.*` / `Response.*` / `throw new HTTPException(...)`, `if (...) return/throw`, branch-local `c.header()` / `c.status()` on straight-line terminal cases, `c.var` promotion, and fused middleware headers (`poweredBy()`) with `HEAD` stripping under Zero-Context with 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` on labeled `break`, `var` declarations, `c.header()` / `c.status()` mutations inside non-terminal / fall-through cases, `c`-shadowing bindings, and `continue` in top-level `switch` statements.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 46 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `non_terminal_switch_early_return_zero_context_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.52] - 2026-12-30

### Added
- **Zero-Context AOT fusion for route-handler loops (`for`, `for..of`, `for..in`, `while`, `do..while`) with early `return` / `throw` (`codegen/inliner.rs`, `codegen/inliner_lift.rs`, `codegen/dispatch_inlined.rs`, `codegen/inliner_placeholder.rs`, `codegen/analysis.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_helpers.rs`, `codegen/define_handler.rs`)**:
  - Added recursive `InlinedStep::Loop { header, do_cond, body }` and `lift_returning_loop_stmt()` to fuse route-handler `for`, `for..of`, `for..in`, `while`, and `do..while` loops (including nested loops, unlabeled `break`/`continue`, `if (...) return/throw ...`, direct `return`/`throw new HTTPException(...)`, branch-local `c.header()`/`c.status()`, `c.var` promotion, and fused middleware headers like `poweredBy()` with `HEAD` stripping) under Zero-Context with zero new runtime helpers and 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` on `for await`, labeled `break`/`continue`, `var` declarations in loop headers, loop-body `c.header()`/`c.status()` mutations outside returning branches, and `c`-shadowing loop bindings.
  - Added shared `steps_have_early_return()` / `steps_any_response()` / `emit_inlined_steps()` helpers and unified `inline_response_contains_token()` usage across `dispatch_chain.rs` and `dispatch_helpers.rs` with zero clones (`@karikomi`).
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 62 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `route_handler_returning_loops_fusion_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.51] - 2026-12-30

### Added
- **Zero-Context AOT fusion for Web Standards `Response.redirect(url, status?)`, `Response.error()`, and preamble-bearing `Response.json(data, init?)` / `new Response(body, init?)` (`codegen/inliner_resp.rs`, `codegen/dispatch_return.rs`, `codegen/dispatch_chain.rs`, `codegen/analysis.rs`)**:
  - Extended `try_inline_raw_response_return()` to fuse `Response.redirect(url, status?)` (1–2 non-spread arguments with full `c.req.*` / `c.var.*` / `c.env.*` rewriting) and `Response.error()` (0 arguments) directly as `InlineKind::RawResponse` with zero new runtime helpers and 0 B bloat on unused apps.
  - Lifted the empty-preamble restriction on `new Response(body, init?)` and `Response.json(data, init?)` so handlers with preceding `const`/`let` bindings, `c.req.*` reads, or `c.var` lookups fuse under Zero-Context instead of falling back to `__PyrisContext`.
  - Allowed `InlineKind::RawResponse` returns to fuse alongside non-header-mutating middlewares (such as `c.set(...)` context injectors and custom auth guards) and inside `app.notFound(() => Response.redirect(...))` via shared `mws_have_headers()` gating, while preserving strict Hono v5 soundness fallbacks when `c.header()`/`c.status()` precede a raw `Response` or when header-mutating middlewares (`poweredBy()`, `cors()`, `requestId()`, etc.) wrap the route or 404 handler.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 57 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `web_response_redirect_error_and_preamble_fusion_with_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.50] - 2026-12-30

### Added
- **Seismic mutation-testing coverage (`@yusaburi`) & architecture audit (`@mitori`) for `codegen/inliner_ctx.rs`, `codegen/dispatch_inlined.rs`, and `codegen/analysis.rs` (`17/24 = 70.8% → 20/24 = 83.3%` raw kill rate, `100.0%` effective with 4 line-grounded equivalent invariants, `324/324` Rust strong tests + `94/94` E2E strong tests, `0` hollow / `0` weak)**:
  - Added compiler integration suite `crates/pyris-compiler/tests/yusaburi_analysis_dispatch_inlined.rs` with 4 targeted oracle tests:
    - `custom_post_if_without_else_c_res_replace_preserves_trailing_head_strip`: verifies trailing `HEAD` body stripping (`__isHead ? new Response(null, __cpr) : __cpr`) when a post-`next()` `if` without an `else` branch replaces `c.res` (`dispatch_inlined.rs`).
    - `custom_post_try_finally_without_catch_preserves_try_body`: verifies `try_steps` are preserved inside `try { ... } finally { ... }` when a post-`next()` `try`/`finally` block omits `catch` (`dispatch_inlined.rs`).
    - `two_overlapping_param_scoped_powered_by_middlewares_do_not_fuse_404`: verifies `can_fuse_404_middlewares` falls through and preserves `__PyrisContext` fallback for multiple overlapping param-scoped pure-static middlewares (`analysis.rs`).
    - `disjoint_404_with_unfused_scoped_mw_keeps_context_uneliminated`: verifies unfused scoped middlewares alongside fusable disjoint 404 middlewares keep `__PyrisContext` uneliminated (`analysis.rs`).

## [1.1.49] - 2026-12-30

### Added
- **Zero-Context AOT fusion for `c.var` destructuring (`const`/`let { k, k2: alias, k3 = def } = c.var`) and static string bracket access (`c.var["key"]`) (`codegen/inliner_ctx.rs`, `codegen/inliner.rs`, `codegen/inliner_lift.rs`, `codegen/middleware_fusion.rs`, `codegen/middleware_custom.rs`)**:
  - Added static string literal support for `c.var["key"]` (including hyphenated/namespaced keys like `c.var["x-tenant-id"]`) alongside `c.var.key` in `inliner_ctx.rs`.
  - Added shared `try_rewrite_c_var_object_destruct_init()` helper to fuse `const` / `let` object destructuring of `c.var` (including aliases, default values, nested object/array patterns with pure empty `{}` / `[]` defaults, and string-literal keys) across route handlers (top-level and lifted `if`/`try`/loop blocks) and custom middlewares (pre-`next()` top-level/nested and post-`next()`), lowering directly to promoted middleware locals / `__PYRIS_MW_VAR_<key>__` placeholders with zero new runtime helpers and 0 B bloat on unused apps.
  - Preserves soundness by safely falling back to `__PyrisContext` on `...rest` patterns, bare `c.var` escape, computed destructuring keys, dynamic bracket keys, unset keys in route handlers, and `var` declarations.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 17 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `c_var_destructuring_and_bracket_access_with_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.48] - 2026-12-30

### Added
- **Zero-Context AOT fusion for post-`next()` `c.res.headers.{set, append, delete}` mutators in custom middlewares (`codegen/middleware_custom.rs`)**:
  - Added statement-level fusion for `c.res.headers.set(k, v)`, `c.res.headers.append(k, v)` (including multi-value `Set-Cookie`), and `c.res.headers.delete(k)` in post-`next()` custom middleware bodies (including `if`/`else`, loops, combined with `c.res = new Response(...)`, 404 paths, `c.redirect()`, and `hono/combine` `except(cond, mw)`), lowering directly to `CustomPostStep::SetHeader` via the existing `__pyris_res_hdr` helper with zero new runtime helpers and 0 B bloat on unused apps.
  - Preserves Fetch API `Headers.set` / `Headers.append` `undefined`-to-`"undefined"` stringification semantics by wrapping dynamic non-string value expressions in `String(...)`, preventing accidental header deletion.
  - Preserves soundness by safely falling back to `__PyrisContext` on pre-`next()` `c.res.headers.*`, invalid arities, spread arguments, or sub-expression usage.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 83 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_post_next_c_res_headers_mutators_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Refactored
- **Codegen modularity (`codegen/middleware_patterns.rs`, `codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/mod.rs`)**:
  - Extracted JS destructuring pattern collection and alpha-renaming (`collect_binding_pattern_names`, `collect_array_elem_names`, `rewrite_custom_binding_pattern`) from `middleware_custom.rs` (2,469 -> 2,262 lines) into a cohesive `middleware_patterns.rs` submodule, keeping all `codegen/*.rs` files well under the 2,500-line ceiling with zero dead symbols or clones.

## [1.1.47] - 2026-12-30

### Added
- **Zero-Context AOT fusion for destructuring bindings (`ObjectPattern` / `ArrayPattern` / `AssignmentPattern`) in custom middlewares and loops (`codegen/middleware_types.rs`, `codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_not_found.rs`, `codegen/dispatch_helpers.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch.rs`, `codegen/analysis_prune.rs`, `codegen/zod_validator.rs`)**:
  - Added shared `rewrite_custom_binding_pattern()` rewriter and `CustomMwStep::DestructDecl` to fuse `const` / `let` object & array destructuring (renamed properties, computed property keys, default values including references to earlier bindings in the same pattern, array elisions/holes, rest elements `...rest`, and nested patterns) across top-level pre-`next()`, nested pre-`next()` branches, post-`next()` (including `const { status, ok } = c.res;`), and `for..of` / `for..in` loop headers into 100% Zero-Context AOT JS with zero new runtime helpers.
  - Supports mutable `let` destructured variable reassignment, pre-to-post variable hoisting (`let ...; ({ ... } = ...);`), 404 paths, and `hono/combine` `except(cond, mw)` wrappers.
  - Preserves JS TDZ and scoping soundness by safely falling back to `__PyrisContext` on `var` destructuring, self- or forward-references in default-value/computed-key expressions, or `next` references inside patterns.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 36 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_destructuring_bindings_fusion_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.46] - 2026-12-30

### Added
- **Seismic mutation-testing coverage (`@yusaburi`) for `codegen/dispatch_guards.rs`, `codegen/middleware_custom.rs`, and `codegen/zod_validator.rs` (`16/24 = 66.7% → 21/24 = 87.5%` raw kill rate, `100.0%` effective with 3 line-grounded equivalent mutants, `315/315` strong tests, `0` hollow / `0` weak)**:
  - Added compiler integration suite `crates/pyris-compiler/tests/yusaburi_guards_custom_zod.rs` with 4 targeted oracle tests:
    - `some_branch_unconditional_throw_in_if_and_c_set_assignment`: verifies unconditional `throw` short-circuiting inside `hono/combine` `some()` branch `if` statements and `c.set()` assignment emission in `dispatch_guards.rs`.
    - `hono_validator_expr_cannot_be_response_and_direct_response_boundaries`: verifies response-type boundary guards in `hono/validator` expression analysis (`middleware_custom.rs`).
    - `custom_loop_header_preserves_let_vs_const_keyword`: verifies `let` vs `const` keyword preservation in custom middleware loop headers (`middleware_custom.rs`).
    - `zod_validator_hook_with_dynamic_redirect_guard_falls_back`: verifies safe fallback behavior when a `zValidator` 3rd-argument hook uses a dynamic `c.redirect(dest)` guard (`zod_validator.rs`).

## [1.1.45] - 2026-12-30

### Added
- **Zero-Context AOT fusion for pre-`next()` and post-`next()` loops (`for`, `for..of`, `for..in`, `while`, `do..while`) in custom middlewares (`codegen/middleware_types.rs`, `codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch_not_found.rs`, `codegen/dispatch.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_helpers.rs`, `codegen/analysis_prune.rs`, `codegen/zod_validator.rs`)**:
  - Added `CustomMwStep::Loop` and `CustomPostStep::Loop` alongside shared loop header parsing (`parse_custom_loop_header`, `parse_for_in_of_left`) to fuse `for`, `for..of`, `for..in`, `while`, and `do..while` loops in both pre-`next()` and post-`next()` custom middlewares into 100% Zero-Context AOT JS with zero new runtime helpers.
  - Supports unlabeled `break;` / `continue;`, early `return c.json(...)` guards, mutable `let` updates and pre-to-post `let` hoisting, `c.set()` / `c.header()`, async `await` inside loops, 404 paths, and `hono/combine` `except(cond, customLoopMw)` wrappers.
  - Preserves soundness by safely falling back to `__PyrisContext` when `await next()` appears inside a loop, when labeled `break`/`continue` is used, when `var` declarations appear in loop headers, or when `for await` is used.
  - Deduplicated `switch` header parsing via `parse_custom_switch_header` to keep `@karikomi` structural clones at 0.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 42 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_pre_and_post_loop_fusion_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.44] - 2026-12-30

### Added
- **Zero-Context AOT fusion for post-`next()` `c.res` replacement and body/header reads in custom middlewares (`codegen/middleware_custom.rs`, `codegen/inliner_ctx.rs`, `codegen/dispatch_inlined.rs`, `codegen/runtime.rs`, `codegen/analysis.rs`, `codegen/mod.rs`)**:
  - Extended `parse_custom_post_stmt()` to lower post-`next()` `c.res = <expr>` assignments to `__pyris_set_res(__cpr, <expr>)`, faithfully mirroring Hono v5's `Context.prototype.res` setter: creating a mutable `Response`, preserving all prior headers except `content-type`, retaining multi-value `Set-Cookie` via `getSetCookie()`, and supporting the `c.res = undefined; c.res = new Response(...)` header-clearing idiom.
  - Extended `collect_ctx_replacements()` in `codegen/inliner_ctx.rs` to rewrite post-`next()` `c.res.{body,bodyUsed,headers,text,json,arrayBuffer,blob,bytes,clone}` and read-only `c.res.headers.{get,has,entries,keys,values,getSetCookie}` against `__PYRIS_POST_RES__` while keeping direct `c.res.headers.{set,append,delete}` mutations, pre-`next()` `c.res = ...`, and `c.res = c.text(...)` on the safe `__PyrisContext` fallback path.
  - Suppressed inner `HEAD` body stripping (`eff_head_aware = false`) when a post-`next()` middleware replaces `c.res` and applied final `HEAD` body stripping after post-`next()` layers complete, matching Hono v5 on `HEAD` requests, 404 overrides, outer onion middlewares, and `hono/combine` `except()` wrappers. Tree-shaken `__pyris_set_res` helper adds 0 B to apps that do not replace `c.res`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 90 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_post_next_c_res_replacement_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.43] - 2026-12-30

### Added
- **Zero-Context AOT fusion for pre-`next()` and post-`next()` `switch` statements in custom middlewares (`codegen/middleware_types.rs`, `codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch_not_found.rs`, `codegen/dispatch.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_helpers.rs`, `codegen/analysis_prune.rs`, `codegen/zod_validator.rs`)**:
  - Added `CustomMwStep::Switch { discriminant, cases, hoisted_vars }` and `CustomPostStep::Switch { discriminant, cases }` alongside `split_switch_case_consequent()`, `parse_custom_pre_switch_stmt()`, and `parse_custom_post_switch_stmt()` to fuse `switch (expr) { case ...: ... [break;] default: ... }` in both pre-`next()` and post-`next()` custom middlewares into 100% Zero-Context AOT.
  - Supports multi-label fall-through (`case "a": case "b":`), block-scoped `case "vip": { ... break; }`, early `return c.json(...)` guards, mutable `let` reassignments and pre-to-post `let` hoisting, `c.set()` / `c.header()` / `c.res.status` dispatch, async `await` inside `case` clauses, 404 paths, and `hono/combine` `except(cond, customSwitchMw)` wrappers, with per-case `{ ... }` lexical scoping in emitted JS.
  - Preserves soundness by safely falling back to `__PyrisContext` when `await next()` appears inside a `switch`, when labeled `break <label>;` is used, or when `var` declarations appear inside a post-`next()` `switch`.
  - Added Differential E2E parity test (`--fail-on-fallback` + live `hono@5.0.0`, 61 assertions) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_pre_and_post_switch_fusion_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.42] - 2026-12-30

### Added
- **Seismic mutation-testing coverage (`@yusaburi`) for `codegen/dispatch_return.rs`, `codegen/dispatch_not_found.rs`, and `codegen/middleware_fusion.rs` (`17/22 = 77.3% → 22/22 = 100.0%` viable mutant kill rate, `308/308` strong tests, `0` hollow / `0` weak / `0` survived / `0` waivers)**:
  - Added compiler integration suite `crates/pyris-compiler/tests/yusaburi_dispatch_return_not_found_fusion.rs` covering:
    - Dynamic-status `HEAD`-aware branching in `build_inlined_return_stmt_inner` (emits `return __isHead ? new Response(null, ...) : new Response(...)` for body-bearing `c.text(..., st)` while omitting redundant `__isHead` ternaries for `c.redirect(..., st)`).
    - `languageDetector` `comp_js` generation in `emit_language_detect_call` (verifying both `ignoreCase: true` and uppercase characters in `supportedLanguages` are required before emitting a lowercased comparison array).
    - Compile-time `undefined` / `void 0` dynamic header deletion fast path in `wrap_return_with_dyn_headers` (asserting direct `__r.headers.delete(...)` without runtime `__hv` set/else branches).
    - Prefix-scoped 404 `basicAuth` guard variable binding (`dispatch_not_found.rs`).
  - Added unit tests `codegen::middleware_fusion::tests::extract_static_header_mw_rejects_multi_stmt_and_malformed_snippets` (rejecting multi-statement and syntax-error middleware snippets in `extract_static_header_middleware`) and `codegen::dispatch_not_found::tests::emit_sync_404_guards_names_first_and_subsequent_basic_auth_vars_distinctly` (verifying `bi == 0` vs `bi > 0` `basicAuth` guard variable naming in `emit_sync_404_guards`).

## [1.1.41] - 2026-12-29

### Added
- **Zero-Context AOT fusion for pre-`next()` `try / catch / finally` blocks in custom middlewares (`codegen/middleware_types.rs`, `codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch_not_found.rs`, `codegen/dispatch.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_helpers.rs`, `codegen/analysis_prune.rs`, `codegen/zod_validator.rs`)**:
  - Added `CustomMwStep::Try { try_steps, catch_clause, finally_steps, hoisted_vars }` and `parse_custom_pre_try_stmt()` to fuse pre-`next()` `try { ... } [catch [(err)] { ... }] [finally { ... }]` blocks in custom middlewares — including async `await` + `c.set()` inside `try`, early `return c.json(...)` inside alpha-renamed `catch (err)` or ES2019 bare `catch {}`, nested `try { JSON.parse(...) } catch {}` inside `if` with mutable `let` updates, `try / catch / finally` with pre-to-post `let` hoisting, 404 paths (with strict-mode `let __pyris_var_N` declarations), and `hono/combine` `except(cond, customPreTryMw)` wrappers — into 100% Zero-Context AOT.
  - Added `CustomMwStep::has_throw_guard()` so `throw new HTTPException(...)` inside `try` with a `catch` clause safely falls back to `__PyrisContext` (preserving JS catch semantics instead of short-circuiting to an early response), alongside soundness fallbacks for destructured `catch` parameters and `await next()` inside `try`/`catch`/`finally`.
  - Unified `emit_custom_if_step_js()` into `emit_custom_control_step_js()` in `codegen/dispatch_guards.rs` (0 structural clones in `@karikomi`), and added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, 44 assertions) in `tests/e2e/hono-middleware.test.ts` plus compiler integration test `custom_pre_next_try_catch_finally_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Changed
- **Extracted pre-`next()` branch/slice parsers from `codegen/middleware_fusion.rs` (`2,523 → 2,176` lines) into `codegen/middleware_custom.rs` (`1,358` lines)**:
  - Moved `parse_custom_pre_branch_stmts`, `parse_custom_pre_slice_stmts`, and `parse_custom_pre_if_stmt` (~347 lines) into `codegen/middleware_custom.rs` so every codegen `.rs` file remains strictly under the `2,500`-line architecture ceiling.

## [1.1.40] - 2026-12-29

### Added
- **Zero-Context AOT fusion for `try / catch / finally` wrapping `await next()` and post-`next()` `try / catch / finally` blocks in custom middlewares (`codegen/middleware_types.rs`, `codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_inlined.rs`)**:
  - Added `CustomPostStep::Try { try_steps, catch_clause, finally_steps }` with `is_await_next_stmt()` and `parse_custom_post_try_stmt()` to fuse both top-level `try { await next(); ... } [catch [(e)] { ... }] [finally { ... }]` (the standard timing/tracing/cleanup pattern) and post-`next()` `try { ... } [catch [(e)] { ... }] [finally { ... }]` blocks (including ES2019 bare `catch {}` and alpha-renamed `catch (err) {}` bindings) into 100% Zero-Context AOT — including pre-to-post `const`/`let` hoisting, `c.get()` / `c.req.param()` placeholder resolution, trailing post-`try` statements, 404 paths, and `hono/combine` `except(cond, customTryFinallyMw)` wrappers.
  - Emitted pure `try { await next(); } finally { ... }` directly without empty `try {} finally {}` wrapper overhead while preserving full JS `try / catch / finally` exception semantics whenever `try_steps` or `catch_clause` is present, and safely falling back to `__PyrisContext` on pre-`next()` statements inside `try`, early returns inside `try`, destructured `catch` parameters, or `await next()` inside `catch`/`finally`.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, 48 assertions covering `try { await next(); } finally { ... }` + pre-to-post hoisting + 404, `try { await next(); maybeFail(); } catch (err) { ... } finally { ... }`, post-`next()` bare `catch {}`, and `except(cond, customTryFinallyMw)`) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_try_catch_finally_fusion_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.39] - 2026-12-29

### Added
- **Zero-Context AOT fusion for mutable `let` declarations and local reassignments in pre-`next()` and post-`next()` custom middlewares (`codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch_helpers.rs`, `codegen/dispatch_chain.rs`)**:
  - Extended pre-`next()` (`extract_static_header_middleware`, `parse_custom_pre_branch_stmts`) and post-`next()` (`parse_custom_post_stmt`) custom middleware extraction to fuse initialized and uninitialized `let` declarations (`let x = expr;`, `let x;`) along with verified local mutations (`=`, `+=`, `-=`, `??=`, `||=`, `&&=`, `++`, `--`) via shared `rewrite_mutable_local_mutation()` — including inside `if` / `else if` / `else` branches and `hono/combine` `except(cond, customLetMw)` wrappers.
  - Preserved exact Hono v5 semantics by emitting `let` bindings as `CustomMwStep::Stmt` / `CustomPostStep::Stmt` (preventing `c.set()` alias/const folding so post-`c.set()` mutations never corrupt route `c.get()` snapshots), hoisting pre-to-post shared `let` declarations into `hoisted_let_decls` in `dispatch_inlined.rs` (including across `except()` skip blocks), checking `AssignmentExpression` RHS in `expr_mentions_ident`, and safely falling back on `var`, `const` reassignment, or outer-scope variable mutation.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, 59 assertions covering pre-`next()` `let` + `c.set()` snapshot + post-`c.set()` mutation read in post-`next()`, uninitialized `let` + async `await` + early guard, post-`next()` `let` + `c.res.status` branches + `+=` / `++`, and `except(cond, customLetMw)` pre-to-post hoisting) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_pre_post_let_fusion_and_soundness_fallbacks` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.38] - 2026-12-29

### Tests
- **Hardened mutation-tested oracles for `codegen/dispatch_inlined.rs`, `codegen/middleware_combine.rs`, and `codegen/inliner_resp.rs` (`@yusaburi` surgical micro-mutation audit)**:
  - Added 6 unit and compiler integration tests across `crates/pyris-compiler/src/codegen/inliner_resp.rs` and `crates/pyris-compiler/tests/yusaburi_dispatch_inlined_combine_resp.rs` covering `inline_fast_decode_calls` exact `__s` length boundary (`len > 3`), equal-duration `timeout()` outer-index preservation vs. shorter-inner precedence on 504 headers, `GET`-only `cors()` dead `OPTIONS` preflight omission, unfusible dynamic redirect fallback safety in `CustomMwStep::Guard` and `CustomMwStep::If`, 2-argument `new Response(body, { status, headers })` integer-status and non-`Response` constructor boundaries, and `hono/combine` nested 2-arg `except()`, multi-guard `except(cond, bearerAuth, basicAuth)` preservation, and mixed-array `except([path, pred], ...)` `||` condition joining.
  - Raised `@yusaburi` surgical micro-mutation kill rate on `dispatch_inlined.rs` + `middleware_combine.rs` + `inliner_resp.rs` from `54.2%` (`13/24`) to `87.5%` (`21/24` killed, `100.0%` effective kill score with 3 line-grounded equivalent invariants; `299/299` strong tests, `0` weak, `0` hollow; `@karikomi` `0` dead symbols and `0` clones across 58 modules).

## [1.1.37] - 2026-12-29

### Added
- **Zero-Context AOT fusion for conditional pre-`next()` `if` / `else if` / `else` custom middleware blocks (`codegen/middleware_types.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_not_found.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch.rs`, `codegen/dispatch_helpers.rs`, `codegen/analysis.rs`, `codegen/analysis_prune.rs`, `codegen/middleware_combine.rs`, `codegen/zod_validator.rs`)**:
  - Added `CustomMwStep::If { condition, consequent, alternate, hoisted_vars }` with recursive `parse_custom_pre_if_stmt()` and `parse_custom_pre_branch_stmts()`, enabling custom pre-`next()` middlewares (and `hono/combine` `except(cond, customIfMw)` wrappers) containing `if` / `else if` / `else` branches with `c.set()`, local `const` declarations, `await` expressions, `c.header()` / `c.status()` / cookie mutations, and nested early-return / `HTTPException` guards to fuse to 100% Zero-Context while safely falling back whenever `await next()` appears inside a conditional branch.
  - Preserved exact Hono v5 `c.set()` / `c.get()` semantics across conditional branches by hoisting `let __pyris_var_N;` (or `let __pyris_var_N = <outer_expr>;` when shadowing an outer middleware `c.set()`) before the `if` statement, disabling literal/alias const-folding on conditionally-set keys, and preserving JSON `undefined` key omission parity for untaken branches.
  - Shared `emit_custom_if_step_js()` across route, 404, and `some()` codegen paths (`0` structural clones in `@karikomi`) and unified `CustomMwStep` recursive traversal (`push_all_exprs`, `collect_set_var_keys`, `has_var_placeholders`, `resolve_placeholders`, `all_guards_simple`, `check_guard_consts`, `check_404_guard_helpers`).
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, 55 assertions covering `if / else if / else` partial `c.set()` + `undefined` JSON parity, outer `c.set()` shadowing & pre-overwrite `c.get()`, async `if / else` with local `const` + `await` + nested early-return guard, direct `throw new HTTPException(...)` with prior `c.header()`, and `except(cond, customIfMw)` bypass) in `tests/e2e/hono-middleware.test.ts` and compiler integration test `custom_pre_next_conditional_if_c_set_fuses_and_conditional_next_falls_back` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Fixed
- **Preserved prior `c.header(...)` response headers on `throw new HTTPException(...)` in middleware guards (`codegen/inliner.rs`)**:
  - Updated `Statement::ThrowStatement` handling in `parse_mw_guard_response()` to prepend accumulated `pre_headers` onto `res.extra_headers`, matching Hono v5 behavior when a middleware sets `c.header(...)` before throwing `HTTPException`.

## [1.1.36] - 2026-12-29

### Added
- **Zero-Context AOT fusion for `hono/combine` `some()` branches using `c.set()` and outer `c.get()` / `c.req.param()` (`codegen/middleware_types.rs`, `codegen/middleware_combine.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_not_found.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch.rs`)**:
  - Extended `StaticHeaderMw` with `some_guard_vars: Vec<(String, String, Option<String>)>` and added `SomeBranch::collect_set_var_keys()`, `SomeBranch::has_var_placeholders()`, and `SomeBranch::resolve_placeholders()`, enabling custom throwing guards with `c.set()`, `bearerAuth({ verifyToken: (t, c) => { c.set(...); return ...; } })`, `basicAuth({ verifyUser, onAuthSuccess: (c, user) => { c.set(...); } })`, and nested `except()` / `every()` branches inside `some()` to fuse to 100% Zero-Context with full `hono/combine`, `hono/bearer-auth`, `hono/basic-auth`, and `hono/http-exception` import pruning.
  - Preserved exact Hono v5 shared-context mutation semantics inside `some()`: hoisted `let __pyris_var_N;` (or `let __pyris_var_N = <outer_expr>;` when shadowing an outer middleware `c.set()`) before the `some()` block so partial `c.set()` mutations prior to a thrown `HTTPException` remain visible to fallback branches and route handlers, while unexecuted branches preserve outer values and JSON `undefined` key omission parity.
  - Resolved `__PYRIS_MW_GET_*` and `__PYRIS_MW_PARAM_*` placeholders inside `some()` custom steps, `csrf` callbacks, and predicates during both route and 404 middleware chain preparation, and tracked `SomeBranch::has_var_placeholders()` in `custom_steps_use_var_placeholders()`.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, 55 assertions covering custom throwing guard + `bearerAuth({ verifyToken })` `c.set()`, `basicAuth({ onAuthSuccess })` `c.set()`, outer `c.set()` shadowing + outer `c.get()` read + partial `c.set()` before throw parity, and nested `except()` inside `some()`) in `tests/e2e/combine-except.test.ts`, and updated `combine_some_callback_auth_and_custom_guards_fuses_zero_context` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.35] - 2026-12-29

### Added
- **Zero-Context AOT fusion for `hono/combine` `some()` with callback `bearerAuth` / `basicAuth` / `csrf` and custom sync/async guards (`codegen/middleware_types.rs`, `codegen/middleware_combine.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch_not_found.rs`, `codegen/analysis.rs`)**:
  - Added `SomeBranch::CustomSteps { steps, is_async, has_user_call }` and enabled callback-backed `SomeBranch::Csrf` (`origin` / `secFetchSite` callbacks) inside `some()`, `every()`-within-`some()`, and `except()`-within-`some()` trees, enabling multi-strategy auth pipelines such as `some(bearerAuth({ verifyToken }), basicAuth({ verifyUser }))`, `some(bearerAuth({ verifyToken }), customAsyncGuard)`, and `some(csrf({ origin: fn }), bearerAuth({ verifyToken }))` to fuse to 100% Zero-Context across routes and 404 paths with full `hono/combine`, `hono/bearer-auth`, `hono/basic-auth`, `hono/csrf`, and `hono/http-exception` import pruning.
  - Preserved exact Hono v5 `some()` semantics via shared `emit_custom_steps_in_some_branch()`: throwing guards (`HTTPException`) and unexpected callback throws in non-last branches fall through to subsequent branches, non-throw early `Response` returns short-circuit immediately without falling through, and custom branches containing `c.set()` safely fall back.
  - Refined `SomeBranch::has_jwt()` so async `some()` guards without a `Jwt` branch avoid declaring unused `__pyris_sjwt_*` variables, and scanned `some_guards` expressions and `has_some_guard_user_call()` in `analysis.rs` so referenced helpers and error wrappers are emitted accurately.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, 90 assertions covering sync/async callback auth, throwing callback fallthrough, 404, non-throw early-return short-circuiting, callback `csrf` + `bearerAuth`, and nested `except`/`every` inside `some()`) in `tests/e2e/combine-except.test.ts` and compiler integration tests in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.34] - 2026-12-29

### Changed
- **Modularized response & throw parsing out of `codegen/inliner.rs` into `codegen/inliner_resp.rs`**:
  - Extracted `parse_headers_object_expr`, `parse_response_init_expr`, `inline_fast_decode_calls`, `parse_static_status_arg`, `parse_static_response_init`, `parse_http_exception_throw`, `parse_throw_stmt`, `parse_inline_return_expr`, and `PreambleItem` / `render_preamble_items` from `crates/pyris-compiler/src/codegen/inliner.rs` (`3,131 → 2,087` lines, `-1,044` lines net) into `crates/pyris-compiler/src/codegen/inliner_resp.rs` (`1,062` lines), bringing every Rust source file in `crates/` below `2,500` lines while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 57 modules.

### Tests
- **Hardened mutation-tested oracles for `codegen/inliner_lift.rs` and `codegen/inliner_ctx.rs` (`@yusaburi` surgical micro-mutation audit)**:
  - Added 6 unit and compiler integration tests across `crates/pyris-compiler/src/codegen/inliner_ctx.rs` and `crates/pyris-compiler/tests/yusaburi_inliner_lift_and_ctx.rs` covering `js_has_free_ident` string-literal skipping and trailing-slash handling, assignment targets and `var` hoisting in lifted statements, `getCookie`/`deleteCookie`/`setCookie` arity and helper distinction, conditional `c.set()` outer-binding shadowing and multi-key isolation, bare `c` identifier and binary-RHS `c` rejection, and `for..of` targets with branch-uninitialized `let` hoisting.
  - Raised `@yusaburi` surgical micro-mutation kill rate on `inliner_lift.rs` + `inliner_ctx.rs` from `41.7%` (`10/24`) to `100.0%` (`24/24` killed, `0` survivors; `290/290` strong tests, `0` weak, `0` hollow).

## [1.1.33] - 2026-12-29

### Added
- **Zero-Context AOT fusion for `hono/combine` `except(cond, customPreMw / customPrePostMw / callbackAuth)` (`codegen/middleware_types.rs`, `codegen/middleware_combine.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch.rs`, `codegen/dispatch_not_found.rs`, `codegen/analysis.rs`)**:
  - Extended `StaticHeaderMw` with `custom_steps_skip_cond: Option<String>` and `custom_steps_skip_inits: Vec<(usize, String)>`, allowing `except()` predicates, mixed `[path, pred]` arrays, and nested `except()` conditions wrapping any middleware lowered to `custom_steps` (inline/imported sync & async custom guards, `HTTPException` throws, `c.set()` context variables, combined pre-`next()` + post-`next()` custom middlewares, and callback-backed `bearerAuth({ verifyToken })` / `basicAuth({ verifyUser, onAuthSuccess })` / `hono/ssg`) to fuse to Zero-Context across route and 404 paths with full `hono/combine` and official middleware import pruning.
  - Preserved exact Hono v5 `c.get()` / `c.var` bypass semantics under `custom_steps_skip_cond`: bypassed `SetVar` bindings disable literal/alias const-folding, hoist `let __pyris_var_N;` (or `= <outer_expr>` when shadowing an outer middleware `c.set()`) before the `if (!(skip_cond === true))` guard, and keep JSON `undefined` key omission parity.
  - Shared `wrap_post_steps_with_skip_cond()` across post-only and combined pre/post `except()` lowering and scanned `custom_steps_skip_cond` in `analysis.rs` (`mw_404_expr` and route `all_expr`) so cookie/query helpers are emitted when referenced in bypass predicates.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, covering custom sync guard + 404, mixed `[path, pred]` + `c.set()` JSON parity, outer `c.set()` override + combined pre/post + `HTTPException`, async custom guard + `c.set()`, and callback `bearerAuth({ verifyToken })`) in `tests/e2e/combine-except.test.ts` and compiler integration test in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.32] - 2026-12-29

### Added
- **Zero-Context AOT fusion for `hono/combine` `except(cond, cache(...))` and `except(cond, methodOverride(...))` (`codegen/middleware_types.rs`, `codegen/middleware_combine.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch.rs`, `codegen/analysis.rs`)**:
  - Extended `CacheMw` with `skip_cond: Option<String>` and wrapped `MethodOverrideMode` in `MethodOverrideMw { mode, skip_cond }`, enabling predicate, mixed `[path, pred]`, and nested `except()` conditions on `hono/cache` and `hono/method-override` (`header`, `query`, and `form` modes) across sync, async/multi-wrap, global 404, scoped 404, and disjoint 404 (`Disjoint404Plan`) paths with full `hono/combine`, `hono/cache`, and `hono/method-override` import pruning.
  - Added `m.caches` to `normalize_combine_middlewares()` `saw_dynamic_post` soundness tracking and scanned `caches` / `method_overrides` `skip_cond` expressions in `analysis.rs` so cookie/query helpers are emitted whenever referenced in bypass predicates.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, covering `except([path, pred], cache({ wait: true }))` miss/hit/predicate-bypass/path-bypass and `except(cond, methodOverride(...))` across `header`, `query`, and `form` modes) in `tests/e2e/combine-except.test.ts` and compiler integration test in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.31] - 2026-12-29

### Added
- **Zero-Context AOT fusion for nested `hono/combine` `except(cond1, except(cond2, ...))` and `some(except(cond, guard), ...)` (`codegen/middleware_combine.rs`, `codegen/dispatch_guards.rs`)**:
  - Replaced `collect_every_leaf_spans()` with recursive `collect_except_leaves()` + `push_except_cond_srcs()`, flattening arbitrarily nested `except()` / `every()` / mixed-condition `[path, pred]` / multi-middleware trees into sequential `except([...conds], leaf_mw)` items with full `hono/combine` and leaf middleware import pruning while preserving `post_before_throw` and async-predicate fallback soundness.
  - Extended `extract_some_branch()` with `combine_except` support via shared `build_except_some_branches()`, enabling `some(except(cond, guard), ...)` and nested `except(cond1, except(cond2, guard))` to fuse directly to Zero-Context `some_guards`.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, covering 2-level and 3-level nested `except()`, mixed `[path, pred]` + `every()`, `except(pred, except(staticPath, bearerAuth))`, and `some(except(cond, bearerAuth), basicAuth)`) in `tests/e2e/combine-except.test.ts` and compiler integration tests in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Fixed
- **Nested `SomeBranch::Any` short-circuit parity in `emit_some_guard_js_with_jwt()` (`codegen/dispatch_guards.rs`)**:
  - Flattened nested `SomeBranch::Any` branches into the enclosing `some()` labeled block so a matching inner branch (e.g. `some(some(bearerAuth, basicAuth), bearerAuth)` or `some(except(cond, bearerAuth), basicAuth)`) breaks out of the outer `some()` guard immediately instead of falling through into subsequent outer branches.

## [1.1.30] - 2026-12-29

### Changed
- **Modularized context-reference rewriting (`codegen/inliner_ctx.rs`)**:
  - Extracted `apply_span_replacements`, `match_c_param_call`, `collect_ctx_replacements`, and `js_has_free_ident` out of `crates/pyris-compiler/src/codegen/inliner.rs` (`4,436 → 3,133` lines, `-1,303` lines net) into `crates/pyris-compiler/src/codegen/inliner_ctx.rs` (`1,318` lines), while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 55 modules.

### Tests
- **Hardened mutation-tested oracles for `codegen/dispatch_helpers.rs` and `codegen/dispatch_chain.rs` (`@yusaburi` surgical micro-mutation audit)**:
  - Added 8 unit and integration tests across `crates/pyris-compiler/src/codegen/dispatch_helpers.rs`, `crates/pyris-compiler/src/codegen/dispatch_chain.rs`, and `crates/pyris-compiler/tests/yusaburi_dispatch_chain_and_helpers.rs` covering `parsed_path_to_js_regex` trailing vs interior wildcards, `contains_js_ident` identifier boundary checks, `try_rewrite_validator_static_access` 4-key vs 5-key threshold, `emit_logger_pre_stmt` default `console.log` vs custom function with `skip_cond`, `build_ctx_ctor` parameter omission when `req_param` is false, distinct vs duplicate `zValidator` target emission, `defineHandler` Form 2 + `onError` with `instanceof HTTPException`, and `defineHandler` Form 2 single `cors({ origin: "*" })` Zero-Context fusion.
  - Raised `@yusaburi` surgical micro-mutation kill rate on `dispatch_helpers.rs` + `dispatch_chain.rs` from `54.2%` (`13/24`) to `91.7%` (`22/24` killed; `280/280` strong tests, `0` weak, `0` hollow; only 2 provably equivalent survivors remain).

## [1.1.29] - 2026-12-29

### Added
- **Zero-Context AOT fusion for multi-middleware `hono/combine` `except(cond, mw1, mw2, ...)` and nested `except(cond, every(mw1, mw2, ...))` (`codegen/middleware_combine.rs`)**:
  - Extended `unwrap_combine_exprs()` with `collect_every_leaf_spans()` so predicate, mixed `[path, pred]`, and dynamic-route-overlapping `except()` calls wrapping multiple middlewares (e.g. `timing()`, `etag()`, `poweredBy()`, `secureHeaders()`, `cors()`, `requestId()`, `prettyJSON()`, `bearerAuth()`, `logger()`) or nested `every(...)` flatten cleanly into sequential `except(cond, leaf_mw)` items while preserving directly fusable single-middleware and multi-guard `except()` fast paths.
  - Strengthened `normalize_combine_middlewares()` soundness checks (`saw_dynamic_post` vs `can_throw` and `cors.is_some()`) so any `except()` where a dynamic/conditional post-`next()` middleware precedes a throwing guard or `cors()` preflight safely falls back to Hono `compose()`, preserving exact Hono v5 semantics.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`) in `tests/e2e/combine-except.test.ts` and compiler integration tests (`combine_except_predicate_multi_middleware_and_nested_every_fuses_zero_context`, `combine_except_predicate_post_before_throw_or_cors_falls_back_safely`) in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.28] - 2026-12-29

### Added
- **Zero-Context AOT fusion for `hono/combine` `except()` with `hono/cors` (`codegen/middleware_types.rs`, `codegen/middleware_fusion.rs`, `codegen/middleware_combine.rs`, `codegen/dispatch_cors.rs`, `codegen/dispatch_inlined.rs`, `codegen/dispatch_return.rs`, `codegen/define_handler.rs`, `codegen/dispatch.rs`, `codegen/analysis.rs`)**:
  - Added `CorsMw::skip_cond: Option<String>` and extended `extract_except_guard_mw()` so `except(cond, cors(...))` and `except([path, pred], cors(...))` across `origin: "*"`, single string, string list, and dynamic `(origin, c) => ...` callbacks fuse to 100% Zero-Context AOT with full `hono/combine` and `hono/cors` import pruning.
  - Added shared `emit_conditional_cors_headers_js()` helper and `__pyris_cors_skip` guard so bypassed requests omit all CORS response headers (`Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Access-Control-Expose-Headers`, `Vary: Origin`), skip `OPTIONS` preflight interception (falling through to route/404), and never invoke dynamic `origin` callbacks when bypassed, while generalizing 404 CORS dispatch in `dispatch.rs` to handle multiple disjoint scoped `cors()` entries.
  - Extended `analysis.rs` to scan `cors.skip_cond` predicates for `__pyris_query`, `__pyris_queries`, and `__pyris_get_cookie` runtime helpers, and added Differential E2E (`--fail-on-fallback` + live `hono@5.0.0`) and compiler integration tests in `tests/e2e/combine-except.test.ts` and `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.27] - 2026-12-29

### Added
- **Zero-Context AOT fusion for `hono/combine` `except()` with `hono/trailing-slash` (`trimTrailingSlash` / `appendTrailingSlash`) and `hono/language` (`languageDetector`) (`codegen/middleware_combine.rs`, `codegen/middleware_types.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_return.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_not_found.rs`, `codegen/dispatch.rs`, `codegen/analysis.rs`)**:
  - Added `skip_cond: Option<String>` to `TrailingSlashMw` and `LanguageDetectorMw`, extending `extract_except_guard_mw()` so `except(cond, trimTrailingSlash(...))`, `except(cond, appendTrailingSlash(...))` (both default post-404 and `alwaysRedirect: true` pre-route modes), and `except(cond, languageDetector(...))` (including `caches: ["cookie"]`) fuse to 100% Zero-Context AOT with full `hono/combine`, `hono/trailing-slash`, and `hono/language` import pruning.
  - Added `LanguageDetectorMw::var_name()` (`__pyris_lang_opt` when conditional) so bypassed requests keep `c.get("language") === undefined` with JSON key omission parity and skip cookie writes (`Set-Cookie` omitted on both 200 and 404 paths), while extending `analysis.rs` to scan `trailing_slashes` and `language_detectors` `skip_cond` predicates for `__pyris_query`, `__pyris_queries`, and `__pyris_get_cookie` helpers.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`) in `tests/e2e/combine-except.test.ts` and compiler integration test `combine_except_predicate_with_trailing_slash_and_language_detector_fuses_zero_context` in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

## [1.1.26] - 2026-12-29

### Changed
- **Modularized inlined Zero-Context route/middleware codegen (`codegen/dispatch_inlined.rs`)**:
  - Extracted `emit_inlined_response_with_mws` and `emit_custom_post_steps_js` out of `crates/pyris-compiler/src/codegen/dispatch.rs` (`4,111 → 2,248` lines, `-1,863` lines net) into `crates/pyris-compiler/src/codegen/dispatch_inlined.rs` (`1,886` lines), bringing both dispatch modules cleanly below 2,500 lines while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 53 modules.

### Tests
- **Hardened mutation-tested oracles for `codegen/middleware_types.rs` and `codegen/analysis_prune.rs` (`@yusaburi` surgical micro-mutation audit)**:
  - Added integration and unit test coverage in `crates/pyris-compiler/tests/yusaburi_middleware_types_and_prune.rs`, `crates/pyris-compiler/src/codegen/middleware_types.rs`, and `crates/pyris-compiler/src/codegen/analysis_prune.rs` covering `CsrfGuard` `secFetchSite`-only callbacks (`has_callback`, `is_async`, `has_user_call`), `CorsOrigin::expr_uses_placeholders` route-param placeholders, `parse_ip4_rule` CIDR prefix length boundaries (`/032`, `/0032`, empty, `/33`), `StaticHeaderMw::custom_steps_use_var_placeholders` (`pre_dyn` / `custom_post_steps`), single-quoted/malformed import source parsing, and `hono_validator_needs_cookie_obj` target/value discrimination.
  - Raised `@yusaburi` surgical micro-mutation kill rate on `middleware_types.rs` + `analysis_prune.rs` from `41.7%` (`10/24`) to `95.8%` (`23/24` killed; `267/267` strong tests, `0` weak, `0` hollow).

## [1.1.25] - 2026-12-28

### Added
- **Zero-Context AOT fusion for `hono/combine` `except()` with `hono/powered-by`, `hono/secure-headers`, `hono/request-id`, and pure post-`next()` custom middlewares (`codegen/middleware_combine.rs`, `codegen/middleware_types.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch_chain.rs`, `codegen/dispatch_not_found.rs`, `codegen/dispatch_return.rs`, `codegen/define_handler.rs`, `codegen/dispatch_cors.rs`, `codegen/dispatch.rs`, `codegen/analysis.rs`)**:
  - Extended `extract_except_guard_mw()` to lower `except(pred, poweredBy(...))`, `except([path, pred], secureHeaders(...))`, and `except(pred, customPostMw)` into conditional `CustomPostStep::If` steps, preserving exact Hono v5 onion unwind order across sync, async, and 404 paths with full import pruning.
  - Added `RequestIdMw::skip_cond` and an optional `__pyris_req_id_opt` binding (`RequestIdMw::var_name()`) so conditional `except(cond, requestId(...))` avoids the non-null string assumption in `json_aot.rs` / `inliner.rs`, preserves `c.get("requestId") === undefined` JSON key omission parity when bypassed, and guards response header emission (`if (__pyris_req_id_opt !== undefined)`) across standard routes, CORS, `defineHandler`, and 404 handlers.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, verifying `poweredBy`, `secureHeaders`, `requestId` default & custom `headerName` + `c.get("requestId")` undefined/JSON parity, custom post-`next()` middlewares, and stacked `except()` combinations across sync/async/mixed routes) in `tests/e2e/combine-except.test.ts` and compiler tests in `crates/pyris-compiler/tests/combine_except_predicate.rs`.

### Changed
- **Modularized dead JSX/middleware import pruning (`codegen/analysis_prune.rs`)**:
  - Extracted `KnownImportFeatures`, `extract_import_source`, `apply_known_import_features`, `JsxPrunePlan`, `compute_jsx_prune_plan`, and `hono_validator_needs_cookie_obj` out of `crates/pyris-compiler/src/codegen/analysis.rs` (`2,714 → 2,430` lines, `-284` lines net, permanently below 2,500 lines) into `crates/pyris-compiler/src/codegen/analysis_prune.rs` (`306` lines), and simplified `RequestIdMw` clones in `crates/pyris-compiler/src/codegen/dispatch.rs` (`4,138 → 4,111` lines, `-27` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 51 modules.

## [1.1.24] - 2026-12-28

### Added
- **Zero-Context AOT fusion for `hono/combine` `except()` with `hono/pretty-json`, `hono/timing`, and `hono/logger` (`codegen/middleware_combine.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch.rs`, `codegen/dispatch_helpers.rs`, `codegen/analysis.rs`)**:
  - Added `skip_cond: Option<String>` to `PrettyJsonMw`, `TimingMw`, and `LoggerMw` and generalized `extract_except_guard_mw()` so all 6 pure post-response official middlewares (`timeout`, `etag`, `compress`, `logger`, `timing`, `prettyJSON`) fuse under `except(pred, mw)` / `except([path, pred], mw)` to 100% Zero-Context AOT across sync, async, multi-wrap (`AsyncWrap::Logger` / `AsyncWrap::PrettyJson`), and 404 paths with full `hono/combine`, `hono/pretty-json`, `hono/timing`, and `hono/logger` import pruning.
  - Extended `analysis.rs` to scan `loggers`, `timings`, and `pretty_jsons` `skip_cond` predicates for `__pyris_query`, `__pyris_queries`, and `__pyris_get_cookie` runtime helpers.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, verifying `prettyJSON` indentation/compact toggle, `Server-Timing` header suppression, `logger` invocation counts, and 3-way combined `except()` stacks across sync/async/mixed routes) in `tests/e2e/combine-except.test.ts`.

### Changed
- **Modularized middleware fusion data types & helpers (`codegen/middleware_types.rs`)**:
  - Extracted `StaticHeaderMw`, `CorsMw`, `CacheMw`, `EtagMw`, `CompressMw`, `LoggerMw`, `TimingMw`, `PrettyJsonMw`, `RequestIdMw`, `LanguageDetectorMw`, `CustomMwStep`, `CustomPostStep`, `SomeBranch`, and `sha1_hex` out of `crates/pyris-compiler/src/codegen/middleware_fusion.rs` (`2,632 → 2,070` lines, `-562` lines net) into `crates/pyris-compiler/src/codegen/middleware_types.rs` (`565` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 50 modules.

## [1.1.23] - 2026-12-28

### Added
- **Zero-Context AOT fusion for `hono/combine` `except()` with `hono/etag` and `hono/compress` (`codegen/middleware_combine.rs`, `codegen/middleware_fusion.rs`, `codegen/dispatch.rs`, `codegen/analysis.rs`)**:
  - Added `EtagMw::skip_cond` and `CompressMw::skip_cond` so `except(pred, etag(...))`, `except([path, pred], etag({ weak: true }))`, `except(pred, compress(...))`, `except([path, pred], compress({ encoding, threshold }))`, and combined `except(etag)` + `except(compress)` stacks compile to 100% Zero-Context AOT across sync, async, multi-wrap (`AsyncWrap::Etag` / `AsyncWrap::Compress`), and 404 paths with full `hono/combine`, `hono/etag`, and `hono/compress` import pruning.
  - Guarded the compile-time static SHA-1 ETag fast path on `et.skip_cond.is_none()` and extended `analysis.rs` to scan `timeouts`/`etags`/`compresses` `skip_cond` predicates for `__pyris_query`, `__pyris_queries`, and `__pyris_get_cookie` runtime helpers.
  - Added Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, verifying `ETag`, `304 Not Modified`, weak `W/"..."`, `Content-Encoding: gzip`, and independent bypass combinations across sync/async/mixed routes) in `tests/e2e/combine-except.test.ts`.

### Changed
- **Modularized route dispatch helpers (`codegen/dispatch_helpers.rs`)**:
  - Extracted path regex/matcher helpers, validator static-access rewriters, and logger/timing emitters out of `crates/pyris-compiler/src/codegen/dispatch.rs` (`4,800 → 4,087` lines, `-713` lines net) into `crates/pyris-compiler/src/codegen/dispatch_helpers.rs` (`761` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 49 modules.

## [1.1.22] - 2026-12-28

### Changed
- **Hardened `middleware_bindings.rs` & `middleware_custom.rs` test suite via `@yusaburi` static oracle & surgical micro-mutation audit (`29.2% → 87.5%` kill rate)**:
  - Verified `253/253` strong test oracles (`0` hollow, `0` weak) across the workspace and added targeted compiler tests (`crates/pyris-compiler/tests/yusaburi_middleware_bindings_and_custom.rs` + unit test in `middleware_bindings.rs`) covering `camel_to_kebab` leading-uppercase & acronym CSP directives, `base64_encode` `len % 3 == 1` padding, `const` template-literal & `u64::MAX` boundaries, `const` string-array `.push()` eviction vs suffix-collision isolation (`OTHER_TOKENS.push`), `ssgParams` arity & `(c) => ...` fallback, `hono/validator` `new Response` / non-Response / 3-arg boundaries, custom post-`next()` `next`-in-call-arg and `let`-decl fallback, and malformed/multi-statement import pruning guards (`7/24 → 21/24` viable mutants killed, `100%` kill rate on `middleware_bindings.rs`).
- **Modularized handler block & conditional statement lifting (`codegen/inliner_lift.rs`)**:
  - Extracted `lift_simple_block_stmt`, `collect_stmt_ctx_replacements`, `lift_rewritten_non_returning_stmt`, `lift_branch_prefix_stmts`, and `lift_conditional_ctx_if` out of `crates/pyris-compiler/src/codegen/inliner.rs` (`5,233 → 4,436` lines, `-797` lines, bringing both `inliner.rs` and `dispatch.rs` below 5,000 lines) into `crates/pyris-compiler/src/codegen/inliner_lift.rs` (`810` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 48 modules.

## [1.1.21] - 2026-12-28

### Added
- **Zero-Context AOT fusion for `hono/ssg` (`codegen/middleware_custom.rs`, `codegen/middleware_fusion.rs`, `codegen/inliner.rs`, `codegen/inliner_mw.rs`)**:
  - Added `extract_ssg_middleware()` and `isSSGContext(c)` placeholder rewriting so `ssgParams(staticArray)`, `ssgParams(() => [...])` (sync & async 0-arg callbacks), `disableSSG()`, `onlySSG()`, and `isSSGContext(c)` (inside handlers, conditional branches, and `hono/combine` `except()` predicates) compile to 100% Zero-Context AOT with full `hono/ssg` import pruning and exact `request.ssgParams` / `x-hono-disable-ssg` / `Hono-SSG-Params` parity against Hono v5.
  - Preserved safe fallback for context-dependent `ssgParams((c) => ...)` callbacks so runtime `Context` access remains 100% Hono-compatible.
  - Added 14-case Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, covering static/sync/async `ssgParams`, `disableSSG`, `onlySSG`, `isSSGContext`, and `ssgParams((c) => ...)` fallback) in `tests/e2e/ssg-fusion.test.ts`.

### Changed
- **Modularized official middleware bindings & handler placeholder rewriting (`codegen/middleware_bindings.rs`, `codegen/inliner_placeholder.rs`)**:
  - Extracted `OfficialMwBindings` and `const` string/number/array folding out of `crates/pyris-compiler/src/codegen/middleware_fusion.rs` (`3,324 → 2,620` lines, `-704` lines) into `crates/pyris-compiler/src/codegen/middleware_bindings.rs` (`739` lines).
  - Extracted handler placeholder rewriting (`__PYRIS_CTX_PLACEHOLDER__`, `isSSGContext`, etc.) out of `crates/pyris-compiler/src/codegen/inliner.rs` (`5,591 → 5,232` lines, `-359` lines) into `crates/pyris-compiler/src/codegen/inliner_placeholder.rs` (`398` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 46 modules.

## [1.1.20] - 2026-12-28

### Added
- **Zero-Context AOT fusion for `hono/combine` with `hono/body-limit` and `hono/timeout` (`codegen/middleware_combine.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch.rs`, `codegen/middleware_fusion.rs`)**:
  - Added `SomeBranch::BodyLimit(BodyLimitGuard)` (wired into `SomeBranch::has_async()`) so `except(pred, bodyLimit(...))`, `except([path, pred], bodyLimit(...), ...guards)`, `some(bodyLimit(...), bearerAuth(...))`, `some(bearerAuth(...), bodyLimit(...))`, and nested `every(...)` branches compile to 100% Zero-Context AOT with both `Content-Length` fast-path and streamed `__pyris_body_limit` fallback parity against Hono v5.
  - Added `TimeoutMw::skip_cond` and conditional `AsyncWrap::Timeout` wrapping so `except(pred, timeout(ms))` and `except([path, pred], timeout(ms))` compile to 100% Zero-Context AOT with zero extra runtime helper bytes and full `hono/combine` / `hono/body-limit` / `hono/timeout` import pruning.
  - Added 24-case Differential E2E parity suite (`--fail-on-fallback` + live `hono@5.0.0`, including chunked `ReadableStream` bodies, `Content-Length` fast path, multi-guard `except`, and conditional `timeout` bypass/504) in `tests/e2e/combine-except.test.ts`.

### Changed
- **Modularized Zero-Context handler chain inlining & fallback emission (`codegen/dispatch_chain.rs`)**:
  - Extracted `build_ctx_ctor`, `emit_chain_return`, and `try_inline_chain` out of `crates/pyris-compiler/src/codegen/dispatch.rs` (`5,390 → 4,801` lines, `-589` lines) into `crates/pyris-compiler/src/codegen/dispatch_chain.rs` (`621` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 44 modules.

## [1.1.19] - 2026-12-28

### Added
- **Top-level immutable `const` numeric & unmutated string-array folding for Zero-Context official middlewares (`codegen/middleware_fusion.rs`, `codegen/middleware_auth.rs`)**:
  - Added `OfficialMwBindings::const_nums`, `OfficialMwBindings::const_str_arrays`, `resolve_const_u64()`, and `resolve_const_str_array()` to fold top-level `const` integers, constant arithmetic over `const` identifiers (e.g. `BASE_LIMIT * 2`), and unmutated `const` string arrays (supporting `as const` / `satisfies` and element-level `const` string references) across `bodyLimit({ maxSize })`, `timeout(duration)`, `prettyJSON({ space })`, `requestId({ limitLength, headerName })`, `cors({ origin, allowMethods, allowHeaders, exposeHeaders, maxAge })`, `bearerAuth({ token })`, `jwk({ alg })`, `compress({ threshold })`, and `ipRestriction({ denyList, allowList })`.
  - Added conservative in-place array mutation eviction (`source_mutates_const_array`) so any `const` array mutated via `.push()`/`.splice()`/index assignment/etc. safely falls back and preserves 100% Hono v5 runtime parity.
  - Extended `tests/e2e/const-auth-fusion.test.ts` with 17-case Differential E2E tests (`--fail-on-fallback` across all 7 middlewares + mutated-array `push()` safety guard).

### Changed
- **Modularized custom post-`next()` & `hono/validator` AST extraction (`codegen/middleware_custom.rs`)**:
  - Extracted `parse_custom_post_stmt`, `expr_mentions_ident`, `expr_cannot_be_response`, `is_direct_response_expr`, and `parse_hono_validator_fn` out of `crates/pyris-compiler/src/codegen/middleware_fusion.rs` (`3,773 → 3,318` lines, `-455` lines) into `crates/pyris-compiler/src/codegen/middleware_custom.rs` (`521` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 43 modules.

## [1.1.18] - 2026-12-28

### Changed
- **Hardened `middleware_auth.rs` & `dispatch_guards.rs` test suite via `@yusaburi` static oracle & surgical micro-mutation audit (`43.5% → 90.9%` kill rate)**:
  - Verified `241/241` strong test oracles (`0` hollow, `0` weak) across the workspace and added targeted compiler integration tests in `crates/pyris-compiler/tests/yusaburi_middleware_auth_and_guards.rs` covering `basicAuth` `onAuthSuccess` arity & `c.set` boundaries, `bearerAuth` `verifyToken` `const`-only/arity rules and nested `{ message }` option parsing, `jwk` `keys: undefined` vs dynamic identifier and missing-`alg` fallback guards, `some(ipRestriction(denyList), ...)` empty-allowList safety, and nested `some(some(...), ...)` distinct label emission (`10/23 → 20/22` viable mutants killed, `100%` kill rate on `middleware_auth.rs`).
  - Simplified `mount_strip_len()` in `crates/pyris-compiler/src/codegen/dispatch_guards.rs` by removing redundant equivalent wildcard branches.
- **Modularized inlined response return-statement & custom-guard codegen (`codegen/dispatch_return.rs`)**:
  - Extracted `emit_language_detect_call`, `emit_language_detect_stmt`, `format_lang_cookie_expr`, `wrap_return_with_lang_cookie`, `wrap_return_with_dyn_headers`, `build_inlined_return_stmt`, `build_inlined_return_stmt_inner`, and `emit_custom_guard_return` out of `crates/pyris-compiler/src/codegen/dispatch.rs` (`6,074 → 5,390` lines, `-684` lines) into `crates/pyris-compiler/src/codegen/dispatch_return.rs` (`702` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 42 modules.

## [1.1.17] - 2026-12-28

### Added
- **Top-level immutable `const` string folding for auth & CORS Zero-Context middlewares (`codegen/middleware_fusion.rs`, `codegen/middleware_auth.rs`)**:
  - Added `OfficialMwBindings::const_strings` and `OfficialMwBindings::resolve_const_str()` to resolve top-level `const` string literals, static template literals, and chained `const` aliases (while strictly excluding `let`/`var` and cross-module ambiguous bindings) across `jwt({ secret, alg, headerName, cookie, realm, verification })`, `jwk({ jwks_uri, alg, ... })`, `bearerAuth({ token, realm, prefix, headerName, ... })`, `basicAuth({ username, password, realm, invalidUserMessage })`, `cors({ origin })`, and `hono/combine` (`some`/`except`) wrappers.
  - Added live Differential E2E tests against Hono v5 (`--fail-on-fallback` + mutable `let` safety guard) in `tests/e2e/const-auth-fusion.test.ts` and registered them in `test:e2e`.

### Changed
- **Modularized `jwt` / `jwk` middleware extraction (`codegen/middleware_auth.rs`)**:
  - Extracted `extract_jwt_or_jwk_mw` out of `crates/pyris-compiler/src/codegen/middleware_fusion.rs` (`3,984 → 3,773` lines, `-211` lines) into `crates/pyris-compiler/src/codegen/middleware_auth.rs` (`833` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 40 modules.

## [1.1.16] - 2026-12-28

### Added
- **Zero-Context AOT fusion for Hono v5 `hono/combine` async JWT guards (`codegen/middleware_fusion.rs`, `codegen/middleware_combine.rs`, `codegen/dispatch_guards.rs`, `codegen/dispatch.rs`, `codegen/dispatch_not_found.rs`, `codegen/analysis.rs`)**:
  - Added `SomeBranch::Jwt(JwtAuthGuard)`, `SomeBranch::has_async()`, and `StaticHeaderMw::has_async_some_guard()` so `except(pred, jwt(...))`, `except([path, pred], jwt(...))`, `some(bearerAuth(...), jwt(...))`, and `some(jwt(...), bearerAuth(...))` fuse into Zero-Context async dispatch chains while pruning `hono/combine` and `hono/jwt` imports.
  - Promoted `c.get("jwtPayload")` directly to local variables (`__pyris_sjwt_{mw_idx}_{si}`) across both non-last and final `some()` / `except()` branches, returning `undefined` on bypassed or non-JWT-authenticated branches and populating the verified payload on JWT-authenticated branches.
  - Added 17-case live Differential E2E tests against Hono v5 (`--fail-on-fallback`) in `tests/e2e/combine-except.test.ts` and registered it in the `test:e2e` suite (`package.json`).

### Fixed
- **Exact Hono v5 `WWW-Authenticate` / `400` / `401` parity for terminal `SomeBranch::Bearer` guards (`codegen/dispatch_guards.rs`)**:
  - Distinguished missing `Authorization` (`401`, `Bearer realm=""`), malformed non-Bearer headers (`400`, `Bearer error="invalid_request"`), and mismatched Bearer tokens (`401`, `Bearer error="invalid_token"`) in terminal `some(..., bearerAuth(...))` branches to match Hono v5.0.0 verbatim.

## [1.1.15] - 2026-12-28

### Changed
- **Hardened `middleware_combine.rs` & `define_handler.rs` test suite via `@yusaburi` static oracle & surgical micro-mutation audit (`37.5% → 81.2%` kill rate)**:
  - Verified `236/236` strong test oracles (`0` hollow, `0` weak) across the workspace and added targeted compiler integration tests in `crates/pyris-compiler/tests/yusaburi_combine_and_define_handler.rs` covering mixed `[string, predicate]` `except()` branch retention, multi-guard `except()` & nested `every()` credential emission, dynamic-overlap path-boundary guards, safe fallbacks for empty `every()` / `async` predicate arrows, fn-only Form 2 `__dh_fail` omission, and `mark_dh_resp_throw_on_error` preamble isolation (`6/16 → 13/16` viable mutants killed).
- **Modularized extended `bearerAuth` / `basicAuth` extraction (`codegen/middleware_auth.rs`)**:
  - Extracted `make_auth_error_res`, `try_extract_auth_verify_steps`, `extract_nested_message_opt`, `extract_bearer_auth_extended`, and `extract_basic_auth_extended` out of `crates/pyris-compiler/src/codegen/middleware_fusion.rs` (`4,586 → 3,965` lines, `-621` lines) into `crates/pyris-compiler/src/codegen/middleware_auth.rs` (`625` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones across all 40 modules.

## [1.1.14] - 2026-12-28

### Added
- **Zero-Context AOT fusion for Hono v5 `hono/combine` `except(condition, ...guards)` predicate functions, mixed arrays, dynamic-route overlaps, and multi-guard chains (`codegen/middleware_combine.rs`, `codegen/dispatch_guards.rs`, `codegen/middleware_fusion.rs`)**:
  - Fuse `except((c) => ..., guard)`, mixed `[string, predicate]` condition arrays, multi-guard `except(cond, g1, g2)` chains, and nested `except(cond, some(...))` / `every(...)` into Zero-Context AOT guard dispatch via `SomeBranch::Any` / `SomeBranch::All` while pruning the `hono/combine` import.
  - Handle string-path `except("/dyn/public/*", guard)` overlapping dynamic routes (such as `/dyn/:section/:id`) with exact Hono v5.0.0 `except()` path-boundary semantics (`"/api/public/*"` matches `"/api/public"` and `"/api/public/..."` without matching `"/api/publicx"`), while safely falling back when `except()` wraps non-guard middlewares (e.g., `poweredBy()`).
  - Added compiler integration tests in `crates/pyris-compiler/tests/combine_except_predicate.rs` and 19-case live Differential E2E tests against Hono v5 (`--fail-on-fallback`) in `tests/e2e/combine-except.test.ts`.

### Changed
- **Modularized `hono/combine` normalization & guard extraction (`codegen/middleware_combine.rs`)**:
  - Extracted `extract_some_branch`, `unwrap_combine_exprs`, `parse_except_condition_paths`, and `normalize_combine_middlewares` out of `crates/pyris-compiler/src/codegen/middleware_fusion.rs` (`4,969 → 4,586` lines, `-383` lines) into a dedicated `crates/pyris-compiler/src/codegen/middleware_combine.rs` submodule.

## [1.1.13] - 2026-12-28

### Added
- **Zero-Context AOT fusion for Hono v5 `defineHandler` Form 2 with `err instanceof HTTPException` in `app.onError` (`codegen/analysis.rs`, `codegen/dispatch.rs`, `codegen/define_handler.rs`, `codegen/inliner.rs`, `codegen/middleware_fusion.rs`, `codegen/runtime.rs`)**:
  - Fuse `defineHandler` Form 2 routes into Zero-Context AOT dispatch chains even when `app.onError` branches on `err instanceof HTTPException` (both block `if (err instanceof HTTPException) { ... }` and ternary `err instanceof HTTPException ? err.getResponse() : ...`), supporting `err.getResponse()` and custom `err.status` / `err.message` handling while preserving `hono/http-exception` imports when referenced.
  - Instantiate genuine `new HTTPException(400, { res, message })` for input validation / malformed JSON & form failures and pass `HTTPException` to `__pyris_dh_resp(schema, val, HTTPException)` for 500 response-schema failures when `app.onError` inspects `instanceof`, achieving 100% Hono v5.0.0 runtime parity while keeping zero extra imports when `instanceof` is unused.
- **Per-handler isolation of sibling sub-router `sub.onError` for root `defineHandler` Form 2 routes (`codegen/middleware_fusion.rs`)**:
  - Replaced the whole-app `app.sub_on_errors.is_empty()` gate with per-handler `__pyris_wrap_err(` filtering so root Form 2 routes still fuse Zero-Context while sub-router `onError` routes safely preserve their isolated error boundaries.
  - Added compiler integration tests in `crates/pyris-compiler/tests/define_handler_and_relative_imports.rs` and live Differential E2E tests against Hono v5 (`--fail-on-fallback`) in `tests/e2e/rpc-client.test.ts`.

## [1.1.12] - 2026-12-28

### Changed
- **Hardened `dispatch_cors.rs` & `dispatch_not_found.rs` test suite via `@yusaburi` static oracle & surgical micro-mutation audit (`50.0% → 81.2%` kill rate)**:
  - Verified `230/230` strong test oracles (`0` hollow, `0` weak) across the workspace and added targeted compiler integration tests in `crates/pyris-compiler/tests/yusaburi_cors_and_not_found.rs` covering exact 4-origin CORS preflight ternary-chain thresholds (with and without `allowHeaders`), synchronous dynamic-origin preflight emission (no spurious async IIFE), `dynamic_stmts` / outer `basicAuth` OPTIONS fast-path safety, and `jwtPayload` promotion variable naming in 404 middleware chains (`8/16 → 13/16` viable mutants killed).
- **Modularized cookie serialization & JSX/HTML loop-unrolling passes out of `codegen/inliner.rs`**:
  - Extracted compile-time `hono/cookie` serialization (`encode_uri_component`, `is_valid_cookie_name`, `serialize_static_cookie_parts`, `serialize_static_cookie`) into `crates/pyris-compiler/src/codegen/inliner_cookie.rs` (`230` lines) and `__pyris_hmap` loop unrolling + CSE hoisting (`optimize_inlined_body`, `inline_top_level_hmap_loops`) into `crates/pyris-compiler/src/codegen/inliner_jsx.rs` (`297` lines), shrinking `crates/pyris-compiler/src/codegen/inliner.rs` from `6,087` to `5,570` lines (`-517` lines) while maintaining `@karikomi` `0` dead symbols and `0` structural clones.

## [1.1.11] - 2026-12-28

### Added
- **Zero-Context AOT fusion for Hono v5 `defineHandler` Form 2 combined with inlinable `app.onError` (`codegen/middleware_fusion.rs`, `codegen/define_handler.rs`, `codegen/dispatch.rs`, `codegen/runtime.rs`)**:
  - Fuse `defineHandler` Form 2 routes (Standard Schema and inline custom validator functions) into Zero-Context AOT dispatch chains even when an inlinable root `app.onError` is registered, while safely falling back to `__PyrisContext` if `app.onError` uses `instanceof` (e.g., `err instanceof HTTPException`) or non-inlinable async/context APIs.
  - Preserves exact Hono v5.0.0 `onError` routing semantics: Standard Schema input validation failures and malformed JSON/form bodies throw `HTTPException`-compatible 400 errors (`{ status: 400, getResponse() }`), `response` Standard Schema mismatches throw 500 errors via `__pyris_dh_resp(schema, val, 1)`, inline validator throws are caught by `app.onError`, and inline validator `Response` returns (e.g., `c.text(..., 400)`) short-circuit directly without invoking `app.onError`.
- **AOT typed RPC client inference for `defineHandler` Form 2 inline custom validator functions in `pyris client` (`crates/pyris-compiler/src/client_gen.rs`)**:
  - Infer strongly typed `param`, `query`, `header`, `form`, `json`, and `body` input types and concrete response types (including `response: (res) => ...` transformer functions and `__pyris_dh_resp` unwrapping) from inline validator functions `(value, c) => ...` with zero external runtime dependencies.
  - Added compiler integration tests in `crates/pyris-compiler/tests/define_handler_and_relative_imports.rs` and live Differential E2E + `tsc --noEmit` verification in `tests/e2e/rpc-client.test.ts`.

## [1.1.10] - 2026-12-28

### Changed
- **Hardened `zod_validator.rs` & `dispatch_guards.rs` test suite via `@yusaburi` static oracle & surgical micro-mutation audit (`46.7% → 86.7%` kill rate)**:
  - Verified `224/224` strong test oracles (`0` hollow, `0` weak) across the workspace and added targeted compiler integration tests in `crates/pyris-compiler/tests/yusaburi_guards_and_zval.rs` covering exact 8-vs-9 property `zValidator("header")` inline threshold, `zValidator` hook dynamic-redirect fallback under outer middleware, `mount()` middleware prefix stripping (`strip_len`), denyList-only `ipRestriction` (without spurious allowList negation), and 1-branch vs 2-branch `some()` labeled-block guard emission (`7/15 → 13/15` viable mutants killed).
- **Modularized 404 Not Found middleware fusion & nested guard codegen (`codegen/dispatch_not_found.rs`)**:
  - Extracted `emit_sync_404_guards`, `emit_nested_404_level`, `prepare_mws_for_404`, `can_emit_unified_404_middlewares`, and `emit_unified_404_middlewares` out of `crates/pyris-compiler/src/codegen/dispatch.rs` (`6,590 → 5,991` lines, `-599` lines) into a dedicated `crates/pyris-compiler/src/codegen/dispatch_not_found.rs` (`623` lines) submodule while maintaining `karikomi` `0` dead symbols and `0` structural clones.

## [1.1.9] - 2026-12-28

### Added
- **Zero-Context AOT fusion for Hono v5 `defineHandler` Form 2 inline custom validator functions `(value, c) => ...` (`handler_helpers.rs`, `codegen/define_handler.rs`, `codegen/runtime.rs`)**:
  - Statically analyze and adapt sync/async inline validator functions across `param`, `query`, `header`, `cookie`, `form`, `json`, `body`, and `response` into 100% Zero-Context AOT guards, rewriting safe `c.text` / `c.json` / `c.html` / `c.body` / `c.redirect` early-return calls to `new Response(...)` while preserving outer middleware headers (`poweredBy`, `requestId`, `cors`, custom `pre`/`post` headers) and `HEAD` semantics.
  - Preserves exact Hono v5.0.0 mixed Standard Schema + inline validator semantics (immediate `Response` short-circuiting, tree-shaking `__pyris_dh_val` to 0 B when all inputs are inline functions, and safe `__PyrisContext` fallback for unsupported `Context` APIs or raw `Response` returning `response` transformers).
  - Added Differential E2E tests in `tests/e2e/v1-1-fusion.{tsx,test.ts}` (`29/29` Zero-Context, `--fail-on-fallback` verified against `hono@5.0.0`) and compiler integration tests in `crates/pyris-compiler/tests/define_handler_and_relative_imports.rs`.

## [1.1.8] - 2026-12-28

### Added
- **AOT typed RPC client inference for Hono v5 `defineHandler` (Form 1 & Form 2 Standard Schema) in `pyris client` (`crates/pyris-compiler/src/client_gen.rs`)**:
  - Infer strongly typed `param`, `query`, `header`, `form`, `json`, and `body` (optional `json` / `form` union) request inputs directly from `defineHandler({ ... })` Standard Schema definitions without external runtime dependencies.
  - Infer concrete JSON response types from explicit `response` Standard Schemas or by propagating `(c, input)` / `{ query, json, body }` destructuring and object spreads through the adapted Form 2 final handler body.
  - Added E2E `tsc --noEmit` (with `@ts-expect-error` negative checks) and live `fetch` verification against `--fail-on-fallback` Zero-Context compiled routes in `tests/e2e/rpc-client.test.ts`.

## [1.1.7] - 2026-12-28

### Changed
- **Hardened compiler test suite via `@yusaburi` static oracle & surgical micro-mutation audit (`43.8% → 87.5%` kill rate)**:
  - Verified `220/220` strong test oracles (`0` hollow, `0` weak) across the workspace and added targeted compiler integration tests in `crates/pyris-compiler/tests/define_handler_and_relative_imports.rs` covering response-only Form 2 `defineHandler({ response })`, explicit `new Response(...)` bypass vs `new Date(0)` / `undefined` / identifier classification, and cross-file relative-imported `createFactory` / `defineHandler` / `createHandlers` resolution (`7/16 → 14/16` viable mutants killed).
- **Modularized CORS preflight & OPTIONS fast-path codegen (`codegen/dispatch_cors.rs`)**:
  - Extracted CORS preflight header assembly, dynamic-origin preflight guards, and OPTIONS fast-path emission out of `crates/pyris-compiler/src/codegen/dispatch.rs` (`7,019 → 6,590` lines, `-429` lines) into a dedicated `crates/pyris-compiler/src/codegen/dispatch_cors.rs` (`449` lines) submodule while maintaining `karikomi` `0` dead symbols and `0` structural clones.

## [1.1.6] - 2026-12-28

### Added
- **Zero-Context AOT fusion for Hono v5 `defineHandler({ param, query, header, cookie, form, json, body, response })` (Form 2 Standard Schema)**:
  - Statically analyze and fuse `defineHandler(options)(...mws, handler)` and `factory.defineHandler(options)(...mws, handler)` (both inline and `const`-bound) into 100% Zero-Context AOT dispatch chains via the new `crates/pyris-compiler/src/codegen/define_handler.rs` submodule, pruning `hono/handler` imports when eliminated.
  - Preserves exact Hono v5.0.0 Form 2 semantics: fixed target validation order (`param` → `query` → `header` → `cookie` → `form` → `json` → `body`), multi-target failure accumulation into HTTP 400 `{ error: "Validation failed", issues }` with dot-joined paths, `body` Content-Type dispatch (`form` vs `json`), `(c, input)` parameter destructuring + `c.req.valid(...)` parity, and `response` Standard Schema validation (HTTP 500 `{ error: "Response validation failed" }` on mismatch; explicit `Response` return bypass).
  - Tree-shaken runtime helpers (`__pyris_dh_val`, `__pyris_dh_resp`) emit 0 B on apps without Form 2 handlers. Inline custom validator functions and apps with `onError` safely fall back to preserve exact Hono v5 behavior.
  - Added Differential E2E tests in `tests/e2e/v1-1-fusion.{tsx,test.ts}` (`27/27` Zero-Context, `--fail-on-fallback` verified) and compiler integration tests in `crates/pyris-compiler/tests/define_handler_and_relative_imports.rs`.

### Fixed
- **Dynamic `status_expr` with CORS / `requestId` & early-return preambles (`codegen/dispatch.rs`)**:
  - Supported dynamic `status_expr` responses alongside dynamic CORS origin / `requestId` headers and emitted `EarlyReturn` / `TryReturn` / `TryCatchReturn` preambles inline, preventing unnecessary fallback on routes returning dynamic-status responses.

## [1.1.5] - 2026-12-28

### Changed
- **Eliminated final 2 `karikomi` structural clone pairs (2 groups / 58 SLOC → 0 clones, 0 dead symbols)**:
  - Unified `rewrite_safe_ctx_expr` and `rewrite_safe_post_ctx_expr` into a shared `rewrite_safe_ctx_expr_inner(..., post_res_var)` implementation.
  - Unified `emit_body_limit_413_hdr` and `emit_timeout_504_hdr` into a shared `emit_plain_text_status_hdr(status, outer_mws, header_pool)` helper.
- **Modularized giant codegen modules (`inliner.rs` & `dispatch.rs`)**:
  - Extracted middleware callback & safe Context-expression rewriting helpers into `crates/pyris-compiler/src/codegen/inliner_mw.rs` (`inliner.rs`: 6,468 → 6,057 lines).
  - Extracted request-id, trailing-slash, JWT, mount, IP-restriction, `some()`, method-override, CSRF, and plain-text status guard emitters into `crates/pyris-compiler/src/codegen/dispatch_guards.rs` (`dispatch.rs`: 7,464 → 6,895 lines).

## [1.1.4] - 2026-12-28

### Added
- **Zero-Context AOT fusion for Hono v5 `defineHandler` / `composeHandlers` (`hono/handler` & `hono/factory`)**:
  - Unwrap `defineHandler(...mws, handler)`, `factory.defineHandler(...mws, handler)`, and `composeHandlers(...handlers)` (both inline and `const`-bound) into 100% Zero-Context AOT chains while automatically adapting plain object/array/primitive (`c.json`), string/template (`c.html`), and `null`/`undefined` (`c.body(null, 204)`) returns to match Hono v5 `toResponse` semantics, pruning `hono/handler` imports when eliminated. Safely preserves options-object `defineHandler({ ... })` (Form 2) without mis-unwrapping.
- **Cross-file relative-imported `createFactory` / `createMiddleware` / `defineMiddleware` / `defineHandler` / `createHandlers` resolution (`handler_helpers.rs`)**:
  - Statically resolve self-contained relative-imported (`./...`, `../...`, including barrel re-exports) factories, middlewares, `defineHandler` chains, and spreadable `...createHandlers(...)` lists into 100% Zero-Context AOT with strict lexical hygiene (exports referencing module-private bindings stay safely imported without leaking), watch-dependency tracking, and automatic pruning of fully-inlined relative imports.
  - Added Differential E2E coverage in `tests/e2e/v1-1-shared-mw.ts` + `tests/e2e/v1-1-fusion.{tsx,test.ts}` (`--fail-on-fallback` verified) and integration tests in `crates/pyris-compiler/tests/define_handler_and_relative_imports.rs`.

## [1.1.3] - 2026-12-28

### Added
- **Zero-Context AOT fusion for `@hono/zod-validator` `"form"` target & 3rd-argument custom hook**:
  - Fuse `zValidator("form", schema)` with a tree-shaken `__pyris_zval_form(request)` helper supporting `application/x-www-form-urlencoded`, `multipart/form-data`, repeated keys / `[]` array fields, non-form Content-Type `{}` parity, and 400 malformed FormData outer-header preservation (0 B overhead when unused).
  - Fuse 3rd-argument custom hooks `zValidator(target, schema, (result, c) => ...)` (passing `{ data, ...parseResult, target }`, supporting `const` bindings, `if` guard early returns with outer middleware headers, `c.get(...)` / `c.req.param(...)` placeholders, and default 400 fallthrough) into 100% Zero-Context AOT (`--fail-on-fallback` verified).
  - Added Differential E2E coverage in `tests/e2e/v1-1-fusion.tsx` / `tests/e2e/v1-1-fusion.test.ts` and integration tests in `crates/pyris-compiler/tests/zvalidator_hook_and_form.rs`.

### Changed
- **Modularized `zValidator` codegen (`codegen/zod_validator.rs`)**: Extracted `ZodValidatorGuard` parsing, header-schema analysis, and guard emission out of `middleware_fusion.rs` and `dispatch.rs` into a dedicated `crates/pyris-compiler/src/codegen/zod_validator.rs` submodule.

## [1.1.2] - 2026-12-27

### Added
- **Hono v5 HTTP `QUERY` method (`app.query(...)`) & typed RPC `$query`**: Support `HttpMethod::Query` end-to-end across static/parameterized routes, `zValidator("json", ...)`, `app.route()` sub-routers (100% Zero-Context AOT), `__PyrisFallbackRouter`, `packages/pyris` `Hono.query()` TypeScript definitions, and `pyris client` `$query` RPC generation.
- **Zero-Context `createFactory({ defaultAppOptions, initApp })` / `new Factory({ initApp })` multi-instance replay**: Statically replay `initApp` callbacks (arrow block, arrow expression, function expression, and method shorthand) across multiple `factory.createApp(opts)` instances and `app.route()` sub-routers while pruning `hono/factory` imports.
- **Multi-file barrel re-export resolution for `app.route()`**: Statically resolve `export { a as b } from`, `export { default as c } from`, `export * from`, and `import + export` sub-router chains with cycle detection (`E003`) and watch-dependency registration.

### Fixed
- **Multi-level `subApp.onError(...)` boundaries in `app.route()`**: Preserve nested sub-router error handlers across single-file and multi-file `app.route()` boundaries matching Hono v5 `compose.js` semantics (including `inNext` fallthrough to parent `app.onError`, non-`Error` cause normalization, and zero overhead when unused).
- **Zero-Context `@hono/zod-validator` `zValidator("header", schema)` case-insensitive keymap & 400 outer headers**: Map lowercase Fetch headers to mixed-case Zod object keys (including `.transform()` / `.pipe()`) and preserve outer `requestId()` / dynamic `cors()` / post-`next()` headers on 400 validation failures.

### Refactored
- **Structural clone consolidation (`karikomi`)**: Deduplicated 5 structural clone pairs (`jsx_aot/discovery.rs`, `analyzer.rs`, `sourcemap.rs`/`pyris-cli`, `codegen/json_aot.rs`, `jsx_aot/env.rs`), reducing clone SLOC from 159 to 58 (-101 clone SLOC, 0 dead symbols).

## [1.1.0] - 2026-12-20

### Added
- **Zero-Context AOT fusion for callback-configured official Hono middlewares**: Fuse `cors({ origin: (origin, c) => ... })`, `csrf({ origin: fn, secFetchSite: fn })`, `bearerAuth({ verifyToken: (token, c) => ... })` (including multi-token arrays and custom realm/prefix/headerName/messages), and `basicAuth({ verifyUser: (u, p, c) => ..., onAuthSuccess })` with sync-first header rejection before any `async` boundary, outer `requestId`/`cors` header preservation on 204/403/401 short-circuits, and automatic unused-import pruning.
- **Zero-Context AOT fusion for custom `(c, next)` middlewares with post-`await next()` logic**: Fuse post-`next()` `const` bindings, dynamic `c.header(k, v, { append })` and `c.header(k, undefined)` header deletion, `c.res.{status,statusText,ok,redirected,type,url}`, `c.res.headers.{get,has}(...)`, `if`/`else` branches, sync/async audit statements, and `c.executionCtx.waitUntil(...)` with exact Hono v5 onion unwind semantics (`__pyris_pn` flags).
- **Laminar Unified 404 & `OPTIONS` preflight fusion**: Fuse static-prefix official and custom middleware stacks across unmatched 404 and `OPTIONS` preflight branches sorted by laminar prefix specificity, eliminating `class __PyrisContext` completely across multi-middleware apps.
- **`pyris client` Zod v4 & `hono/validator` input/output schema AOT inference**: Infer distinct TypeScript input and validated output types from `@hono/zod-validator` (Zod v4 AST: `z.object`, primitives, `literal`, `enum`, `array`, `record`, `tuple`, `union`/`discriminatedUnion`, `intersection`, `z.coerce.*`, `.default()`, `.optional()`, `.nullable()`, `.transform()`, `.pipe()`) and `hono/validator` (`json`, `query`, `param`, `header`, `form`), propagating `c.req.valid(...)` types into RPC response types in O(1) time without running `tsc`.

### Improved
- **Web-Standards `Bun.serve()` real HTTP throughput (`>1.0x` across all 5 scenarios)**: Add a zero-slice root-path fast path (`__pathStart === -1 || __pathStart + 1 === __url.length ? "/"`) and `pathname.length > 1` `%`-scan guard in `dispatch.rs`, achieving `1.05x`–`1.70x` throughput over Hono v5 across all 5 `Bun.serve()` HTTP scenarios (`GET /`, `GET /api/v1/health`, `GET /users/42`, `GET /posts/98765`, `GET /does-not-exist`).

## [1.0.6] - 2026-12-20

### Fixed
- **`--explain` & `RuntimeFeatures` parity on same-path `next()` fallthrough routes**: Fuse both static and dynamic same-pattern `next()` fallthrough routes (e.g. guard + terminal handler registered separately on `/api/ab` or `/items/:id`) consistently across dispatch emission, `OptimizationReport` (`[ZERO-CTX]` & `--fail-on-fallback`), `context_eliminated`, and unused handler pruning.
- **Custom `(c, next)` middleware `c.req.param()` resolution**: Defer `c.req.param(...)` lookup inside custom middlewares via route-parameter placeholders instead of prematurely evaluating against an empty parameter slice (`"undefined"`), and support Zero-Context pre-`next()` dynamic `c.header("x-name", expr)`.
- **Post-codegen helper pruning for inlined `app.onError`**: Scan hoisted `const __pyris_err` expressions alongside `fetch()` when tree-shaking JSON/HTML runtime helpers so helpers used exclusively by an inlined `app.onError` handler (such as `__pyris_jkv`) are never pruned.
- **Cloudflare Workers `ExecutionContext` error parity**: Throw `Error("This context has no ExecutionContext")` matching Hono v5 (`context.ts`) when `c.executionCtx` is accessed without an `ExecutionContext` in both Zero-Context and `__PyrisContext` fallback modes.
- **JSX child `{raw(...)}`, plain-object child escaping, and `<Suspense>` in `c.html()`**: Inline `{raw(...)}` JSX child expressions AOT without double-escaping, align non-`HtmlEscapedString` plain-object children with Hono v5 (`""`), raise the JSX AOT recursion depth cap from `6` to `24`, and resolve single & nested `<Suspense>` boundaries in `c.html()` as well as `renderToReadableStream()`.
- **`__PyrisContext` `ResponseInit` object, `HEAD` fallback middleware, `hono/jwk`, and `%25`-preserving URI path decoding**: Support `{ status, headers }` as the 2nd argument on `c.body()`/`text()`/`json()`/`html()`, preserve multi-`Set-Cookie` headers in `newResponse()`, strip response bodies on `HEAD` requests handled by 404 fallback middlewares (such as `serveStatic`), normalize `verification.typ` and empty `401` `statusText` in `hono/jwk`, and align `pathname` / `c.req.path` percent-decoding (`__pyris_dec_path`) with Hono v5's `getPath`.
- **`pyris dev` & Vite/Bun plugin transitive relative TS dependency tracking**: Track non-inlined relative TypeScript/JavaScript helper modules transitively in `CompileOutput::dependencies`, write `dev-app.mjs` atomically with generation guarding, and respawn the dev worker when passthrough relative imports change so Bun/Node ESM module caches never serve stale code.

### Improved
- **Zero-Context post-response middleware combination fusion**: Fuse distinct combinations of `timing()`, `logger()`, `prettyJSON()`, `etag()`, and `compress()` Zero-Context in exact Hono v5 onion post-`next()` order (innermost to outermost) instead of falling back to runtime `Context` composition.
- **Zero-Context `hono/proxy` `{ ...c.req, headers: ... }` spread**: Rewrite `...c.req` inside `proxy()` option objects to `raw: request`, allowing the canonical Hono `proxy()` header-forwarding pattern to compile 100% Zero-Context.

## [1.0.5] - 2026-12-19

### Fixed
- **Post-codegen `__queryStart` declaration soundness**: Upgrade the `let __q;` pathname header to `const __queryStart = ...` whenever any merged or fused route (such as same-path `next()` fallthrough handlers reading `c.req.query(...)`) emits a `__queryStart` reference, preventing `ReferenceError: __queryStart is not defined` at runtime.
- **Hono v5 `set res()` header-merge parity**: Align `__PyrisContext.set res(val)` with Hono v5's `context.ts` by merging only existing `this._res.headers` (not unmaterialized `this._headers`), fixing spurious `X-Request-Id` headers on `timeout()` / `onError` `err.getResponse()` responses while keeping `c.header()` preservation in `get res()`, `newResponse()`, `body()`, `text()`, `json()`, `html()`, and `redirect()`.

## [1.0.4] - 2026-12-19

### Fixed
- **Chained `.basePath()` on app construction**: Persist the `basePath` prefix in `const app = new Hono().basePath("/v2")` and `const app = factory.createApp().basePath("/v2")` (previously discarded during analysis, causing routes, middlewares, and `pyris client` RPC types to register at `/` instead of `/v2`).
- **Parameterized 404 fallback middleware matching & param extraction**: Match parameterized middleware paths (such as `app.use("/v2/tenants/:tenantId/*", jwt(...))`) in the 404 fallback branch via compiled regex `.exec(pathname)` and populate `c.req.param(...)` (`__nfParams`), fixing auth bypass on unmatched sub-paths and matching Hono v5 parity.
- **`hono/combine` `except()` in 404 fallback**: Honor `except_paths` exclusions in the 404 fallback middleware dispatch so unmatched requests to excluded paths (e.g. `POST /api/public` under `except("/api/public", bearerAuth(...))`) skip the guarded middleware.
- **`methodOverride({ app })` module-load TDZ `ReferenceError`**: Hoist `const app = { fetch: __pyris_fetch, request: __pyris_request }` ahead of top-level statements and handler declarations when `dynamic_stmts` is empty so `methodOverride({ app })` never crashes at import time.
- **Node.js / Deno ESM extensionless relative import resolution**: Resolve extensionless relative passthrough imports (e.g. `../lib/format` -> `../src/lib/format.ts`) to existing files on disk when rewriting imports so compiled bundles run natively on Node.js ESM as well as Bun and Cloudflare Workers.

### Improved
- **Accurate `--explain` diagnostics for post-response middleware combinations**: Report `middleware combination requires runtime Context composition` for incompatible middleware combinations (such as `timing()` + `prettyJSON()`, `cache()` + `timing()`, or duplicate `timing()` / `requestId()` / `languageDetector()`) instead of misdiagnosing them as handler fallbacks.

## [1.0.3] - 2026-12-19

### Fixed
- **Relative passthrough import rewriting**: Rewrite relative import specifiers (`./...`, `../...`) when merging nested `app.route()` sub-apps and when writing compiled output to a different directory (`CompileOptions::out_dir` in `pyris build` and `pyris dev`), preventing `Cannot find module` crashes in multi-level projects.
- **Hono v5 onion error-handling parity (`__pyris_compose_head` / `__pyris_compose2`)**: Catch thrown errors (`HTTPException` / runtime errors) at each middleware dispatch level and invoke `onError(err, c)` into `c.res` without aborting outer middleware post-`next()` phases, preserving outer headers such as `secureHeaders()` and `requestId()` on 401/413/500 responses.
- **Prepared-header preservation on `c.res` and `c.newResponse()`**: Preserve headers set via `c.header()` prior to `c.res` materialization or `c.newResponse()` (fixing missing `X-Request-Id` on `cors()` `OPTIONS` preflights and `streamSSE()` responses).
- **Multi-`Set-Cookie` source-order preservation**: Preserve exact registration order when mixing dynamic and static `setCookie()` / `deleteCookie()` calls inside Zero-Context handlers.

### Improved
- **Dynamic JSX attributes in AOT SSR (`__pyris_hattr`)**: Support dynamic non-boolean, non-style JSX attributes (e.g. `<a href={item.href}>`, `<img src={u.avatar}>`) with null/undefined omission and HTML escaping matching `hono/jsx`, unlocking Zero-Context SSR and component import pruning for real-world component libraries.
- **Zero-Context `c.redirect()` with preamble statements**: Allow static `c.redirect(url, status)` after preamble statements such as `await c.req.parseBody()` and `setCookie()`.

## [1.0.2] - 2026-12-19

### Fixed
- **Post-codegen handler & import pruning soundness**: Generate `fetch()` and `ChainPool` before handler hoisting and import pruning so handlers still referenced by fallback chains (e.g., `HEAD` fallbacks of Zero-Context `GET` routes) and their imports (such as `hono/cookie`) are never erroneously pruned.
- **Node.js multi-`Set-Cookie` forwarding**: Preserve multiple `Set-Cookie` headers via `headers.getSetCookie()` in both `pyris dev` (Node.js runner) and `pyris init --template node` (`server.mjs`).

### Improved
- **Selective cross-file `app.route()` IIFE isolation**: Only wrap sub-app handlers/middlewares that actually reference a module-local top-level binding in `ModuleScope`, unlocking Zero-Context inlining and AOT middleware fusion for all other routes in multi-file apps.
- **Dead trailing middleware pruning**: Prune middlewares registered after a terminating route handler (`<= 1` parameter, no `next`), preventing later global middlewares (such as `jsxRenderer` mounted on a separate sub-app) from blocking Zero-Context optimization on earlier routes.

## [1.0.1] - 2026-12-19

### Added
- `pyris init [dir] [-t|--template cloudflare|bun|node] [--force]` CLI scaffolder for creating ready-to-run 100% Zero-Context Hono v5 + Pyris starter projects (`bunx pyris init my-app` / `npx pyris init my-app`) with `package.json`, `tsconfig.json`, `.gitignore`, `src/index.ts`, plus `wrangler.toml` (`cloudflare`) or `server.mjs` (`node`).

## [1.0.0] - 2026-12-18

First stable release of **Pyris**, an ahead-of-time (AOT) compiler for Hono v5 applications powered by Rust and `oxc` (`0.162.0`).

### Highlights
- **100% Hono v5 API Compatibility & Pure Web Standards Output**: Compiles standard `import { Hono } from "hono"` TypeScript/JavaScript/JSX apps into zero-dependency Web Standards `fetch(req, env, executionCtx)` modules for Cloudflare Workers, Bun, Deno, and Node.js.
- **Universal Zero-Context AOT Compiler**: Eliminates `class __PyrisContext` completely across static and dynamic routes, supporting:
  - Full control flow (`if`/`else`, `switch`, `try`/`catch`, `for`/`for..of`/`while`, early returns, callbacks/closures referencing `c`).
  - Handler-local and cross-middleware `c.set()` / `c.get()` / `c.var` variable promotion (including multi-layer auth → RBAC chains and `requestId()` / `jwt()` / `languageDetector()`).
  - Static and dynamic `c.status(...)`, `c.header(...)` (including dynamic header names, `{ append: true }`, and 3rd-arg override precedence), `c.notFound()` (default and inlinable custom `app.notFound`), and `c.executionCtx.waitUntil(...)`.
- **Complete Official Middleware & Validator AOT Fusion**: Fuses `poweredBy`, `secureHeaders`, `cors` (including dedicated `OPTIONS` `204` preflight), `bearerAuth`, `basicAuth`, `csrf`, `requestId`, `trimTrailingSlash`, `appendTrailingSlash`, `bodyLimit`, `logger`, `timing`, `timeout`, `etag`, `compress`, `cache`, `jwt`, `jwk`, `prettyJson`, `languageDetector`, `methodOverride`, `ipRestriction`, `combine`, `accepts`, `cookie`, `http-exception`, `hono/validator`, `@hono/zod-validator`, `streaming`, `proxy`, `factory`, `app.mount()`, and `jsx-renderer` with automatic unused-import pruning.
- **JSX & `hono/html` SSR AOT Engine**: Compiles `hono/jsx`, `hono/html`, cross-file components, barrel re-exports, spread props, early returns, `.filter().map()` single-loop fusion, and `jsxRenderer` / `c.setRenderer()` into zero-closure HTML string builders (up to **30.8x** vs Hono v5).
- **Optimization Diagnostics & CI Gate**:
  - `pyris build --stats` / `--explain` / `--json` report per-route Zero-Context coverage, fused middleware ratio, `__PyrisContext` elimination, pruned imports, and concrete fallback reasons.
  - `pyris build --fail-on-fallback` enforces 100% Zero-Context coverage in CI pipelines.
- **Tooling & Ecosystem**: Native Rust CLI (`pyris build`, `pyris dev` with zero-downtime hot reload, `pyris client` AOT typed RPC client), `pyris/vite` and `pyris/bun` bundler plugins, VLQ Source Map v3, and `oxc_minifier` integration.

---

## [0.9.3] - 2026-12-18
- Added `pyris build --fail-on-fallback` CI Zero-Context gate (with `--json` report support).
- Refreshed `docs/ARCHITECTURE.md` and added `docs/MIGRATION.md` (Hono v5 → Pyris migration guide).

## [0.9.2] - 2026-12-18
- Added cross-middleware and intra-middleware `c.get()` / `c.var` Zero-Context fusion (e.g., `requestId()` → Auth `c.set()` → RBAC `c.get()` guard).
- Added Zero-Context `c.notFound()` inlining when an inlinable custom `app.notFound()` is registered.
- Fixed `OptimizationReport` to accurately report `jsxRenderer` and `c.setRenderer` middlewares as `[FUSED]`.

## [0.9.1] - 2026-12-18
- Refreshed `README.md` and `packages/pyris/README.md` with full `v0.9.x` Bun 1.4.4 benchmarks, Zero-Context highlights, and `--stats`/`--explain` CLI examples.

## [0.9.0] - 2026-12-18
- Added `OptimizationReport` (`RouteReport`, `MiddlewareReport`) to `pyris-compiler` and `pyris build --stats` / `--explain` / `--json` to `pyris-cli`.

## [0.8.0 – 0.8.7] - 2026-12-15 to 2026-12-18
- Universal Zero-Context compiler expansion: `let`/loops, `switch`/`try-catch`, branch-local headers/status/cookies, dynamic keys/status/header names, closures referencing `c`, handler-local `c.set`/`c.get`/`c.var`, nested `c.executionCtx.waitUntil(...)`, and CI/CD Node 24 workflow upgrades.

## [0.7.0 – 0.7.14] - 2026-12-13 to 2026-12-15
- Full official Hono middleware AOT fusion (`logger`, `timing`, `timeout`, `etag`, `compress`, `jwt`, `jwk`, `prettyJson`, `languageDetector`, `methodNotAllowed`, `ipRestriction`, `combine`, `methodOverride`, `cache`, `mount`, `factory`, `accepts`, `signedCookie`, `streaming`, `proxy`, `app.route()` folding).
