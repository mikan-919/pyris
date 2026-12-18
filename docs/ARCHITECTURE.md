# Pyris Architecture & Hono v5 Compatibility Specification

Pyris is an ahead-of-time (AOT) compiler for [Hono](https://hono.dev/) v5-compatible TypeScript/JavaScript/JSX applications, written in Rust on top of `oxc` (`0.162.0`).

Its goal is twofold:
1. **100% Hono v5 API Compatibility**: Existing Hono applications, official middlewares, JSX SSR components, and Cloudflare Workers/Bun/Node/Deno handlers work with zero behavioral drift.
2. **Ahead-of-Time Compiled Execution**: Route trees, middleware chains, `basePath`/`route()` composition, JSON/JSX serialization, validation, and `Context` usage are resolved at build time into flat, zero-overhead JavaScript `fetch(req, env, executionCtx)` handlers.

---

## 1. Core Design Principles

### 1.1 Static-First with Safe Dynamic Fallback
To guarantee 100% Hono compatibility while maximizing AOT performance, Pyris separates route and middleware registrations into two tiers:
- **Static Tier (Fast Path)**: Paths, sub-app compositions, official middlewares, and JSX/JSON responses resolvable at compile time. Compiled directly into specialized `switch`/segment-trie dispatch code with pre-bound middleware pipelines and Zero-Context inlined handlers.
- **Dynamic Fallback Tier**: Patterns that inherently depend on runtime state (e.g., routes registered inside loops over runtime arrays, dynamically computed paths). Instead of failing compilation by default, Pyris emits a diagnostic warning (or error under `--strict`) and falls back to a minimal runtime router only for those dynamic entries.

### 1.2 Preserve Hono's Exact Execution Semantics
AOT compilation must never alter observable Hono behavior:
- **Onion Model**: Middleware runs in exact registration order before and after downstream handlers (`await next()`).
- **Multi-Match & Fallthrough**: Multiple matching middleware and handlers execute in order; if a handler invokes `next()`, control continues to the next matching handler (including `404` `notFound` if none returns a `Response`).
- **Error Handling**: Exceptions thrown in handlers or middleware propagate to the nearest `onError` handler (or default `500` handler).
- **Web Standard I/O**: Generated bundles target standard `Request` / `Response` (`fetch(req, env, ctx)`), running natively on Cloudflare Workers, Bun, Deno, and Node.js.

### 1.3 Minimal Runtime Footprint & Zero-Context Elimination
Generated output contains only the helpers actually referenced by the application:
- If every route is compiled via the **Zero-Context** fast path (sync or async), `class __PyrisContext` is completely omitted from the output bundle — even when external runtime imports (such as `zod`) remain.
- Fully fused imports (`hono`, `hono/powered-by`, `hono/secure-headers`, `hono/cors`, `hono/bearer-auth`, `hono/basic-auth`, `hono/csrf`, `hono/request-id`, `hono/trailing-slash`, `hono/body-limit`, `hono/logger`, `hono/timing`, `hono/timeout`, `hono/etag`, `hono/compress`, `hono/cache`, `hono/jwt`, `hono/jwk`, `hono/pretty-json`, `hono/language`, `hono/method-override`, `hono/ip-restriction`, `hono/combine`, `hono/accepts`, `hono/cookie`, `hono/http-exception`, `hono/validator`, `@hono/zod-validator`, `hono/streaming`, `hono/proxy`, `hono/factory`, `hono/html`, `hono/jsx`, `hono/jsx-renderer`) are automatically pruned when no remaining runtime reference needs them.

---

## 2. Compilation Pipeline

```text
Source (.ts / .tsx / .js / .jsx)
  │
  ▼
[Stage 1: Project Graph & Parse]  (project.rs + oxc_parser + oxc_transformer)
  │  Resolve multi-file static import/export graph, cross-file sub-apps,
  │  JSX component barrels, and record `CompileOutput.dependencies`
  ▼
[Stage 2: Hono Static Analyzer]   (analyzer.rs + path.rs)
  │  Track `new Hono()`, chains, `basePath()`, `route()`, `use()`, `notFound()`,
  │  `onError()`, official middleware factories, and `zValidator(...)`
  ▼
[Stage 3: Route IR & Trie]        (ir.rs + trie.rs)
  │  Normalize paths, resolve per-route middleware chains, build static map
  │  + compiled segment trie, detect shadowed routes (`W002`)
  ▼
[Stage 4: AOT Specialization]     (codegen/* + jsx_aot/*)
  │  - Zero-Context sync/async handler inlining (inliner.rs)
  │  - Official middleware & `@hono/zod-validator` AOT fusion (middleware_fusion.rs)
  │  - `hono/cookie` Zero-Context serialization & parsing (inliner.rs)
  │  - Static JSON schema serializer & `c.json()` fast path (json_aot.rs)
  │  - `hono/jsx` & `hono/html` string-builder SSR AOT (jsx_aot/*)
  │  - Context usage analysis & runtime helper tree-shaking (analysis.rs, runtime.rs)
  ▼
[Stage 5: Dispatch & Output]      (codegen/dispatch.rs + sourcemap.rs + oxc_minifier)
     Emit specialized `fetch(req, env, executionCtx)` dispatcher, optional
     VLQ Source Map v3, optional oxc minification, and structured diagnostics
```

### Stage 1: Project Graph & Parse (`project.rs`)
- Parses TypeScript/JSX/ESM using `oxc_parser` and strips TypeScript types.
- Resolves multi-file static `import` / `export` graphs (including directory `index.ts` and barrel re-exports) so sub-apps (`app.route('/users', usersApp)`) and JSX components (`import { Card } from '../shared/ui'`) are flattened into a single compilation unit.
- Records every resolved source file (entry, sub-apps, imported JSX component files, and barrel re-export modules) in `CompileOutput.dependencies` so CLI `--watch`/`dev` and bundler plugins (`pyris/vite`, `pyris/bun`) invalidate accurately on cross-directory edits.

### Stage 2: Hono Static Analyzer (`analyzer.rs`, `path.rs`)
- Recognizes `import { Hono } from 'hono'` and `import { Hono } from 'pyris'`.
- Tracks instance bindings, method chaining (`app.get('/a', h1).post('/b', h2)`), `basePath('/api/v1')`, and recursive cross-file `app.route('/prefix', subApp)`.
- Parses Hono path patterns into typed segments:

| Pattern | Segment Kind | Example |
|---|---|---|
| `/users` | `Static("users")` | Exact segment match |
| `/:id` | `Param { name: "id", regex: None, optional: false }` | Captures single segment |
| `/:id{[0-9]+}` | `Param { name: "id", regex: Some("^[0-9]+$"), optional: false }` | Regex-constrained param |
| `/:id?` | `Param { name: "id", regex: None, optional: true }` | Optional trailing segment |
| `/*` | `Wildcard` | Matches remaining path |

### Stage 3: Route IR & Multi-Tier Dispatch (`ir.rs`, `trie.rs`, `codegen/dispatch.rs`)
1. **Method Switch**: Top-level `switch (req.method)` with `ALL` and `HEAD`→`GET` parity preserved.
2. **Exact Static Table**: Routes with only static segments compile to a flat `switch (pathname)` (V8/JSC jump-table friendly, O(1) dispatch, zero allocations).
3. **Compiled Segment Trie (`trie.rs`)**: Parameterized and wildcard routes compile into nested `indexOf('/', pos)` / `slice()` decision trees—avoiding runtime `RegExp` execution except for explicit `:param{regex}` constraints (hoisted as module-level `const _re_N = /^...$/`).
4. **Pre-Bound Middleware Pipelines**: Computes the exact ordered handler chain `[mw1, mw2, routeHandler]` for each route at compile time.

### Stage 4: AOT Specialization Passes

#### 4.1 Universal Zero-Context Sync & Async Inlining (`codegen/inliner.rs`)
Handlers that only use statically analyzable `Context` operations are compiled directly into `new Response(...)` without allocating a `__PyrisContext` instance:
- Supports `c.text`, `c.json`, `c.html`, `c.body`, `c.redirect`, `c.notFound` (both default 404 and inlinable custom `app.notFound(...)`), `c.status` (static and dynamic status expressions), and `c.header` (static and dynamic header names/values with `{ append?: true }` and 3rd-arg override precedence).
- Supports `c.req.param()`, `c.req.query()`, `c.req.queries()`, `c.req.header()`, `c.req.parseBody()`, `await c.req.json()`, `await c.req.text()`, `await c.req.arrayBuffer()`, `await c.req.blob()`, `await c.req.formData()`, `c.req.routePath`, and `c.req.matchedRoutes`.
- Supports handler-local `c.set("key", val)` / `c.get("key")` / `c.var.<key>` (including overwrites, conditional `if`/`else`, early-return, `switch`, and `try`/`catch` branches) as well as promoted cross-middleware variables.
- Supports Cloudflare Workers bindings: `c.env.<BINDING>` (direct `env.<BINDING>` access), top-level and nested `c.executionCtx.waitUntil(...)`, `c.executionCtx.passThroughOnException()`, and standalone `await <expr>;` statements in async handlers.
- Supports local `const`/`let` bindings, loops (`for`/`for..of`/`while`), `if`/`else` & `switch` & `try`/`catch` control flow, callbacks/closures referencing `c`, conditional headers/cookies/status, `hono/cookie` (`getCookie`, `setCookie`, `deleteCookie`, `getSignedCookie`, `setSignedCookie`), `hono/streaming` (`stream`, `streamText`, `streamSSE`), `hono/proxy`, and `hono/accepts`.

#### 4.2 Official Middleware & Validator AOT Fusion (`codegen/middleware_fusion.rs`)
Official Hono middlewares are fused directly into the route's Zero-Context code path when their options are statically known:
- **Headers & Security**: `poweredBy()`, `secureHeaders()`, `cors()` (including dedicated `OPTIONS` `204` preflight fast paths), `csrf()`, `etag()`, `compress()`, `prettyJson()`, `cache()`.
- **Auth & Access Control**: `bearerAuth()`, `basicAuth()`, `jwt()` (HS256/WebCrypto), `jwk()`, `ipRestriction()`, `combine` (`some`/`every`/`except`).
- **Request Lifecycle & Routing**: `requestId()`, `trimTrailingSlash()` / `appendTrailingSlash()`, `bodyLimit()`, `logger()`, `timing()`, `timeout()`, `languageDetector()`, `methodOverride()`, `methodNotAllowed()`, `app.mount()`.
- **Custom Sync & Async Middlewares**: Fuses `c.set("key", expr)` → `c.get("key")`/`c.var.<key>` across both multi-middleware chains (e.g., `requestId()` → auth `c.set("user", ...)` → RBAC guard reading `c.get("user")` → route handler) and intra-middleware chains, alpha-renamed local `const` bindings (including `await`), standalone `await` statements, and early-return / `throw new HTTPException(...)` guards with exact outer `pre`/`post` header merging.
- **Validators**: `hono/validator` and `@hono/zod-validator` (`json` | `query` | `param` | `header` | `cookie`) fuse input extraction, validation, `c.req.valid(...)` binding, and outer middleware header merging directly into Zero-Context handlers.
- **Exceptions & Renderers**: `hono/http-exception` lowers directly into Zero-Context responses (including inlinable `app.onError`), and `hono/jsx-renderer` / `c.setRenderer()` fuse directly into `c.render(...)` AOT string builders.

#### 4.3 JSON AOT Serialization (`codegen/json_aot.rs`)
- Static JSON object/array literals are pre-serialized at compile time into constant strings (`"{\"ok\":true}"`).
- Dynamic object literals with statically known keys and primitive/typed fields compile to specialized string concatenation builders (bypassing `JSON.stringify` reflection overhead while escaping dynamic strings safely).

#### 4.4 `hono/jsx` & `hono/html` SSR AOT (`jsx_aot/*`)
Organized into five focused submodules under `crates/pyris-compiler/src/jsx_aot/`:
- `discovery.rs`: Collects local and cross-file JSX components (including barrel `export { ... } from ...` re-exports) and records dependencies.
- `env.rs`: Static prop binding environment, spread-prop tracking, and expression safety checks.
- `compiler.rs`: Lowers JSX elements, fragments, conditional expressions, early `if (...) return <...>;` / `return null;` branches, `<Comp {...props} />` spread props (single-eval `__sp` bindings + static post-spread override folding), and `.map(...)` / `.filter(...).map(...)` single-loop fusion into zero-closure `for` loops.
- `renderer.rs`: Emits HTML-escaped string concatenation (`__pyris_esc`) and `hono/html` tagged template lowering.
- `mod.rs`: Public entry points and JSX AOT integration tests.

### Stage 5: Source Maps, Minification, Optimization Report & Diagnostics (`sourcemap.rs`, `diagnostics.rs`, `codegen/analysis.rs`)
- `--sourcemap`: Generates VLQ Source Map v3 (`.js.map` + `//# sourceMappingURL=...`).
- `--minify`: Runs `oxc_minifier` (mangle + compress) on the generated JS output.
- `--stats` / `--explain` / `--fail-on-fallback` / `--json`: Emits `OptimizationReport` (Zero-Context route coverage, fused middleware ratio, `__PyrisContext` elimination status, pruned import count, output size, and per-route/per-middleware fallback reasons). `--fail-on-fallback` exits with status code `1` if any route or middleware falls back to runtime Context, enabling CI Zero-Context regression gates.
- Diagnostics with `oxc_span`:
  - `W001`: Dynamic route/middleware registration detected (falling back to runtime router; error under `--strict`).
  - `W002`: Shadowed / unreachable route detected (e.g., `/*` registered before `/users`).
  - `E001`: Invalid Hono path pattern syntax (e.g., malformed regex constraint).

---

## 3. Hono v5 Compatibility Matrix

| Feature Area | API / Behavior | AOT Strategy | Status |
|---|---|---|---|
| **Core App** | `new Hono({ strict })`, `app.fetch`, `app.request` | Compiled `fetch(req, env, ctx)` + thin `request` wrapper | Implemented |
| **HTTP Methods & Chaining** | `get`, `post`, `put`, `delete`, `patch`, `options`, `all`, `on`, chaining | Method `switch` + fluent receiver tracking | Implemented |
| **Routing Grammar** | Static, `:param`, `:param{regex}`, `:param?`, `*`, `strict: false` | Static `switch` + `indexOf` segment trie + hoisted `RegExp` | Implemented |
| **Composition** | `app.route(path, subApp)`, `app.basePath(path)` (single & cross-file) | Compile-time route graph flattening | Implemented |
| **Middleware & Onion Model** | `app.use(path, ...mw)`, `await next()`, multi-match fallthrough | Static per-route middleware chains & unrolling | Implemented |
| **Official Middleware Fusion** | `poweredBy`, `secureHeaders`, `cors`, `bearerAuth`, `basicAuth` | Zero-Context compile-time fusion + import pruning | Implemented |
| **Validation & Cookies** | `@hono/zod-validator` (`zValidator`), `hono/cookie` | Zero-Context async fusion, `safeParseAsync`, static `Set-Cookie` | Implemented |
| **JSX & HTML SSR** | `hono/jsx`, `hono/html`, cross-file barrels, early returns, spread props, `.filter().map()` | Direct HTML string-builder AOT + zero-closure loop unrolling | Implemented |
| **Cloudflare Workers** | `c.env`, `c.executionCtx.waitUntil`, `passThroughOnException` | Direct `env` / `executionCtx` lowering in Zero-Context handlers | Implemented |
| **Error / 404** | `app.notFound(h)`, `app.onError(h)`, `HTTPException` | Compiled fallback branch & `try/catch` wrapper | Implemented |
| **Dynamic Fallback** | Runtime-computed paths / conditional registrations | Hybrid runtime fallback + `W001` diagnostic (`--strict` error) | Implemented |
| **Tooling & Bundlers** | `pyris build --watch`, `pyris dev`, `pyris/vite`, `pyris/bun` | Dependency-graph watch/HMR + native Rust CLI | Implemented |

---

## 4. Crate & Package Layout

```text
crates/
├── pyris-compiler/
│   └── src/
│       ├── lib.rs                      # Public API (`compile_source`, `compile_file`, `CompileOutput`)
│       ├── project.rs                  # Multi-file module graph & dependency collector
│       ├── analyzer.rs                 # Hono AST extraction (routes, middleware, sub-apps, validators)
│       ├── path.rs                     # Hono path grammar parser (Static / Param / Regex / Optional / Wildcard)
│       ├── ir.rs                       # Normalized AppIR, RouteIR, MiddlewareIR, ContextUsage
│       ├── trie.rs                     # Compiled segment trie builder
│       ├── diagnostics.rs              # Structured warnings/errors with source spans
│       ├── sourcemap.rs                # VLQ Source Map v3 generator
│       ├── codegen/
│       │   ├── mod.rs                  # Top-level JS/ESM emitter & minifier integration
│       │   ├── analysis.rs             # Context usage analysis & helper/import tree-shaking
│       │   ├── dispatch.rs             # Method switch, static table, and trie dispatch codegen
│       │   ├── inliner.rs              # Zero-Context sync/async handler & `hono/cookie` inliner
│       │   ├── json_aot.rs             # Static & schema-specialized JSON AOT serializer
│       │   ├── middleware_fusion.rs    # Official middleware & `@hono/zod-validator` AOT fusion
│       │   └── runtime.rs              # Slim `__PyrisContext` & dynamic fallback runtime helpers
│       └── jsx_aot/
│           ├── mod.rs                  # JSX AOT entry points & unit tests
│           ├── discovery.rs            # Local & cross-file/barrel JSX component discovery
│           ├── env.rs                  # Prop binding environment & expression safety analysis
│           ├── compiler.rs             # JSX AST lowering (spread props, early returns, loop fusion)
│           └── renderer.rs             # HTML-escaped string builder & `hono/html` lowering
└── pyris-cli/
    └── src/
        └── main.rs                     # `pyris build` (with dependency-aware `--watch`) & `pyris dev`

packages/
└── pyris/
    └── src/
        ├── index.ts                    # JS/TS runtime re-exports & types
        ├── cli.ts                      # Node/Bun CLI wrapper invoking native `pyris` binary
        ├── resolve-bin.ts              # Platform binary resolver
        ├── vite-plugin.ts              # `pyris/vite` plugin (with `addWatchFile` for dependencies)
        └── bun-plugin.ts               # `pyris/bun` plugin
```

---

## 5. CLI Watch & Dev Mode

Both `pyris build --watch` and `pyris dev` consume `CompileOutput.dependencies` returned by `compile_file`:
- On each successful build, the CLI updates its tracked dependency list to include all resolved cross-directory imports (e.g., `../shared/components.tsx`, sibling monorepo route modules, or barrel re-exports) in addition to the entry directory (and `.env` in `pyris dev`).
- Modifying or removing any tracked dependency triggers an automatic rebuild (and debounced server restart in `pyris dev`).
