# Pyris Architecture & Hono v5 Compatibility Specification

Pyris is an ahead-of-time (AOT) compiler for [Hono](https://hono.dev/) v5-compatible TypeScript/JavaScript/JSX applications, written in Rust on top of `oxc` (`0.162.0`).

Its goal is twofold:
1. **100% Hono v5 API Compatibility**: Existing Hono applications, official middlewares, JSX SSR components, and Cloudflare Workers/Bun/Node/Deno handlers work with zero behavioral drift.
2. **Ahead-of-Time Compiled Execution**: Route trees, middleware chains, `basePath`/`route()` composition, JSON/JSX serialization, validation, RPC client types, and `Context` usage are resolved at build time into flat, zero-overhead JavaScript `fetch(req, env, executionCtx)` handlers.

---

## 1. Core Design Principles

### 1.1 Static-First with Safe Dynamic Fallback
To guarantee 100% Hono compatibility while maximizing AOT performance, Pyris separates route and middleware registrations into two tiers:
- **Static Tier (Fast Path)**: Paths, sub-app compositions, official & custom middlewares, and JSX/JSON responses resolvable at compile time. Compiled directly into specialized `switch`/segment-trie dispatch code with pre-bound middleware pipelines, laminar unified 404 branches, and Zero-Context inlined handlers.
- **Dynamic Fallback Tier**: Patterns that inherently depend on runtime state (e.g., routes registered inside loops over runtime arrays, dynamically computed paths). Instead of failing compilation by default, Pyris emits a diagnostic warning (or error under `--strict`) and falls back to a minimal runtime router only for those dynamic entries.

### 1.2 Preserve Hono's Exact Execution Semantics
AOT compilation must never alter observable Hono behavior:
- **Onion Model**: Middleware runs in exact registration order before and after downstream handlers (`await next()`), including short-circuit skipping of inner post-`next()` blocks when an inner guard returns early.
- **Multi-Match & Fallthrough**: Multiple matching middleware and same-path handlers execute in order; if a handler invokes `next()`, control continues to the next matching handler (fusing Zero-Context across same-path fallthrough chains, or delegating to `404` `notFound` if none returns a `Response`).
- **Error Handling**: Exceptions thrown in handlers or middleware propagate to the nearest `onError` handler (or default `500` handler) while preserving outer post-`next()` headers.
- **Web Standard I/O**: Generated bundles target standard `Request` / `Response` (`fetch(req, env, ctx)`), running natively on Cloudflare Workers, Bun, Deno, and Node.js.

### 1.3 Minimal Runtime Footprint & Zero-Context Elimination
Generated output contains only the helpers actually referenced by the application:
- If every route and 404 branch is compiled via the **Zero-Context** fast path (sync or async), `class __PyrisContext` is completely omitted from the output bundle — even when external runtime imports (such as `zod`) remain.
- Fully fused imports (`hono`, `hono/powered-by`, `hono/secure-headers`, `hono/cors`, `hono/bearer-auth`, `hono/basic-auth`, `hono/csrf`, `hono/request-id`, `hono/trailing-slash`, `hono/body-limit`, `hono/logger`, `hono/timing`, `hono/timeout`, `hono/etag`, `hono/compress`, `hono/cache`, `hono/jwt`, `hono/jwk`, `hono/pretty-json`, `hono/language`, `hono/method-override`, `hono/ip-restriction`, `hono/combine`, `hono/accepts`, `hono/cookie`, `hono/http-exception`, `hono/validator`, `@hono/zod-validator`, `hono/streaming`, `hono/proxy`, `hono/factory`, `hono/html`, `hono/jsx`, `hono/jsx-renderer`) are automatically pruned when no remaining runtime reference needs them.

---

## 2. Compilation Pipeline

```text
Source (.ts / .tsx / .js / .jsx)
  │
  ▼
[Stage 1: Project Graph & Parse]  (project.rs + oxc_parser + oxc_transformer)
  │  Resolve multi-file static import/export graph, cross-file sub-apps,
  │  JSX component barrels, and transitive relative TS dependencies
  ▼
[Stage 2: Hono Static Analyzer]   (analyzer.rs + path.rs)
  │  Track `new Hono()`, chains, `basePath()`, `route()`, `use()`, `notFound()`,
  │  `onError()`, official middleware factories, and `zValidator(...)`
  ▼
[Stage 3: Route IR & Trie]        (ir.rs + trie.rs)
  │  Normalize paths, resolve per-route middleware chains, build static map
  │  + compiled segment trie, detect shadowed routes (`W002`)
  ▼
[Stage 4: AOT Specialization]     (codegen/* + jsx_aot/* + client_gen.rs)
  │  - Zero-Context sync/async handler inlining (inliner.rs)
  │  - Official (static + callback) & custom post-next() middleware fusion (middleware_fusion.rs)
  │  - `hono/cookie` Zero-Context serialization & parsing (inliner.rs)
  │  - Static JSON schema serializer & `c.json()` fast path (json_aot.rs)
  │  - `hono/jsx` & `hono/html` string-builder SSR AOT (jsx_aot/*)
  │  - Zod v4 & `hono/validator` RPC client input/output type inference (client_gen.rs)
  │  - Context usage analysis & post-codegen helper tree-shaking (analysis.rs, runtime.rs)
  ▼
[Stage 5: Dispatch & Output]      (codegen/dispatch.rs + sourcemap.rs + oxc_minifier)
     Emit specialized `fetch(req, env, executionCtx)` dispatcher, laminar 404 fusion,
     optional VLQ Source Map v3, optional oxc minification, and structured diagnostics
```

### Stage 1: Project Graph & Parse (`project.rs`)
- Parses TypeScript/JSX/ESM using `oxc_parser` and strips TypeScript types.
- Resolves multi-file static `import` / `export` graphs (including directory `index.ts`, extensionless ESM imports, and barrel re-exports) so sub-apps (`app.route('/users', usersApp)`) and JSX components (`import { Card } from '../shared/ui'`) are flattened into a single compilation unit with selective IIFE isolation only where top-level bindings would collide.
- Records every resolved source file (entry, sub-apps, imported JSX component files, barrel re-export modules, and transitive non-inlined relative TS/JS utilities) in `CompileOutput.dependencies` so CLI `--watch`/`dev` and bundler plugins (`pyris/vite`, `pyris/bun`) invalidate accurately on cross-directory edits.

### Stage 2: Hono Static Analyzer (`analyzer.rs`, `path.rs`)
- Recognizes `import { Hono } from 'hono'`, `import { Hono } from 'pyris'`, and `createFactory().createApp()`.
- Tracks instance bindings, method chaining (`app.get('/a', h1).post('/b', h2)`), chained `new Hono().basePath('/api/v1')`, and recursive cross-file `app.route('/prefix', subApp)`.
- Parses Hono path patterns into typed segments:

| Pattern | Segment Kind | Example |
|---|---|---|
| `/users` | `Static("users")` | Exact segment match |
| `/:id` | `Param { name: "id", regex: None, optional: false }` | Captures single segment |
| `/:id{[0-9]+}` | `Param { name: "id", regex: Some("^[0-9]+$"), optional: false }` | Regex-constrained param |
| `/:id?` | `Param { name: "id", regex: None, optional: true }` | Optional trailing segment |
| `/*` | `Wildcard` | Matches remaining path |

### Stage 3: Route IR & Multi-Tier Dispatch (`ir.rs`, `trie.rs`, `codegen/dispatch.rs`)
1. **Zero-URL Path Extraction**: Extracts `pathname` directly from `request.url` with a zero-slice fast path for `"/"` (`__pathStart === -1 || __pathStart + 1 === __url.length ? "/"`), and runs `%25`-preserving URI decoding (`__pyris_dec_path`, matching Hono v5's `getPath`) only when `pathname.length > 1 && pathname.indexOf("%") !== -1`.
2. **Method Switch**: Top-level `switch (req.method)` with `ALL` and `HEAD`→`GET` parity preserved.
3. **Exact Static Table**: Routes with only static segments compile to a flat `switch (pathname)` (V8/JSC jump-table friendly, O(1) dispatch, zero allocations).
4. **Compiled Segment Trie (`trie.rs`)**: Parameterized and wildcard routes compile into nested `indexOf('/', pos)` / `slice()` decision trees—avoiding runtime `RegExp` execution except for explicit `:param{regex}` constraints (hoisted as module-level `const _re_N = /^...$/`).
5. **Laminar Unified 404 Fusion**: Static middleware prefixes (`/api/*`, `/api/secure/*`, `/admin/*`, `*`) form a laminar family (every pair is either nested or disjoint). Pyris sorts matching 404 prefixes most-specific-first and emits unified Zero-Context 404 + `OPTIONS` preflight branches without allocating `__PyrisContext`.

### Stage 4: AOT Specialization Passes

#### 4.1 Universal Zero-Context Sync & Async Inlining (`codegen/inliner.rs`)
Handlers that only use statically analyzable `Context` operations are compiled directly into `new Response(...)` without allocating a `__PyrisContext` instance:
- Supports `c.text`, `c.json`, `c.html`, `c.body`, `c.redirect`, `c.notFound` (both default 404 and inlinable custom `app.notFound(...)`), `c.status` (static and dynamic status expressions), and `c.header` (static and dynamic header names/values with `{ append?: true }`, `undefined` header deletion, and 3rd-arg/`ResponseInit` override precedence).
- Supports `c.req.param()`, `c.req.query()`, `c.req.queries()`, `c.req.header()`, `c.req.parseBody()`, `await c.req.json()`, `await c.req.text()`, `await c.req.arrayBuffer()`, `await c.req.blob()`, `await c.req.formData()`, `c.req.routePath`, and `c.req.matchedRoutes`.
- Supports handler-local `c.set("key", val)` / `c.get("key")` / `c.var.<key>` (including overwrites, conditional `if`/`else`, early-return, `switch`, and `try`/`catch` branches) as well as promoted cross-middleware variables.
- Supports Cloudflare Workers bindings: `c.env.<BINDING>` (direct `env.<BINDING>` access), top-level and nested `c.executionCtx.waitUntil(...)`, `c.executionCtx.passThroughOnException()`, and exact `Error("This context has no ExecutionContext")` parity when `executionCtx` is absent.
- Supports local `const`/`let` bindings, loops (`for`/`for..of`/`while`), `if`/`else` & `switch` & `try`/`catch` control flow, callbacks/closures referencing `c`, conditional headers/cookies/status, `hono/cookie` (`getCookie`, `setCookie`, `deleteCookie`, `getSignedCookie`, `setSignedCookie`), `hono/streaming` (`stream`, `streamText`, `streamSSE`), `hono/proxy` (including `{ ...c.req, headers }`), and `hono/accepts`.

#### 4.2 Official Middleware & Custom Onion Middleware AOT Fusion (`codegen/middleware_fusion.rs`)
Official and custom Hono middlewares are fused directly into the route's Zero-Context code path:
- **Headers & Security (Static + Callback Options)**: `poweredBy()`, `secureHeaders()`, `cors()` (static string/array origins plus dynamic `origin: (origin, c) => ...` callbacks with dedicated `OPTIONS` `204` preflight fast paths), `csrf()` (static origins plus `origin` and `secFetchSite` callbacks with exact `method -> content-type -> secFetchSite -> origin` short-circuiting), `etag()`, `compress()`, `prettyJson()`, `cache()`, and post-response combinations (`timing`, `logger`, `prettyJSON`, `etag`, `compress`) in innermost-to-outermost onion order.
- **Auth & Access Control (Static + Callback Options)**: `bearerAuth()` (static `token` / array `token` plus `verifyToken: (token, c) => ...` with sync-first `401`/`400` header validation before any `async` boundary), `basicAuth()` (static user/password pairs plus `verifyUser: (u, p, c) => ...` and `onAuthSuccess`), `jwt()` (HS256/WebCrypto), `jwk()`, `ipRestriction()`, `combine` (`some`/`every`/`except`).
- **Request Lifecycle & Routing**: `requestId()`, `trimTrailingSlash()` / `appendTrailingSlash()`, `bodyLimit()`, `logger()`, `timing()`, `timeout()`, `languageDetector()`, `methodOverride()`, `methodNotAllowed()`, `app.mount()`.
- **Custom Sync & Async Middlewares (Pre- & Post-`await next()`)**: Fuses `c.set("key", expr)` → `c.get("key")`/`c.var.<key>` across multi-middleware chains, alpha-renamed local `const` bindings (hoisted across `await next()`), early-return / `throw new HTTPException(...)` guards, and post-`await next()` response inspection & mutation (`c.header(k, v, { append })`, `c.header(k, undefined)`, `c.res.{status,statusText,ok,redirected,type,url}`, `c.res.headers.{get,has}(...)`, `if`/`else`, sync/async audit statements, and `c.executionCtx.waitUntil(...)`) with `__pyris_pn{idx}` onion unwind flags.
- **Validators**: `hono/validator` and `@hono/zod-validator` (`json` | `query` | `param` | `header` | `cookie`) fuse input extraction, validation, `c.req.valid(...)` binding, and outer middleware header merging directly into Zero-Context handlers.
- **Exceptions & Renderers**: `hono/http-exception` lowers directly into Zero-Context responses (including inlinable `app.onError`), and `hono/jsx-renderer` / `c.setRenderer()` fuse directly into `c.render(...)` AOT string builders.

#### 4.3 JSON AOT Serialization (`codegen/json_aot.rs`)
- Static JSON object/array literals are pre-serialized at compile time into constant strings (`"{\"ok\":true}"`).
- Dynamic object literals with statically known keys and primitive/typed fields compile to specialized string concatenation builders (bypassing `JSON.stringify` reflection overhead while escaping dynamic strings safely).

#### 4.4 `hono/jsx` & `hono/html` SSR AOT (`jsx_aot/*`)
Organized into five focused submodules under `crates/pyris-compiler/src/jsx_aot/`:
- `discovery.rs`: Collects local and cross-file JSX components (including barrel `export { ... } from ...` re-exports) and records dependencies.
- `env.rs`: Static prop binding environment, spread-prop tracking, and expression safety checks.
- `compiler.rs`: Lowers JSX elements, fragments, dynamic HTML attributes (`__pyris_hattr`), conditional expressions, early `if (...) return <...>;` / `return null;` branches, `{raw(...)}` children, `<Comp {...props} />` spread props, and `.map(...)` / `.filter(...).map(...)` single-loop fusion into zero-closure `for` loops (up to depth 24), while preserving `<Suspense>` resolution and `createContext`/`useContext` semantics.
- `renderer.rs`: Emits HTML-escaped string concatenation (`__pyris_esc`) and `hono/html` tagged template lowering.
- `mod.rs`: Public entry points and JSX AOT integration tests.

#### 4.5 AOT Typed RPC Client Generator (`client_gen.rs`)
- `pyris client <entry.ts> -o <client.ts>` extracts the full static route graph (including `basePath` and cross-file `app.route()`) and emits a zero-dependency TypeScript RPC client (`createClient(baseUrl)`).
- Infers separate **Input** and **Validated Output** TypeScript types directly from `@hono/zod-validator` (Zod v4 AST: `z.object`, `z.string`, `z.number`, `z.boolean`, `z.literal`, `z.enum`, `z.array`, `z.record`, `z.tuple`, `z.union`, `z.discriminatedUnion`, `z.intersection`, `z.coerce.*`, `.default()`, `.optional()`, `.nullable()`, `.transform()`, `.pipe()`) and `hono/validator` (`json`, `query`, `param`, `header`, `form`), propagating `c.req.valid(...)` bindings into inferred response types in O(1) time without `tsc`.

### Stage 5: Source Maps, Minification, Optimization Report & Diagnostics (`sourcemap.rs`, `diagnostics.rs`, `codegen/analysis.rs`)
- `--sourcemap`: Generates VLQ Source Map v3 (`.js.map` + `//# sourceMappingURL=...`).
- `--minify`: Runs `oxc_minifier` (mangle + compress) on the generated JS output.
- `--stats` / `--explain` / `--fail-on-fallback` / `--json`: Emits `OptimizationReport` (Zero-Context route coverage aligned 1:1 with merged dispatch branches, fused middleware ratio, `__PyrisContext` elimination status, pruned import count, output size, and per-route/per-middleware fallback reasons). `--fail-on-fallback` exits with status code `1` if any route or middleware falls back to runtime Context, enabling CI Zero-Context regression gates.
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
| **Routing Grammar** | Static, `:param`, `:param{regex}`, `:param?`, `*`, `strict: false`, `%25` URI decode | Zero-slice `"/"` + static `switch` + `indexOf` segment trie | Implemented |
| **Composition** | `app.route(path, subApp)`, `app.basePath(path)` (single & cross-file) | Compile-time route graph flattening + selective IIFE isolation | Implemented |
| **Middleware & Onion Model** | `app.use(path, ...mw)`, pre/post `await next()`, same-path `next()` fallthrough | Zero-Context onion unwind (`__pyris_pn`) + laminar 404 fusion | Implemented |
| **Official Middleware Fusion** | 20+ official Hono middlewares (static & callback `cors`/`csrf`/`bearerAuth`/`basicAuth`) | Zero-Context compile-time fusion + unused-import pruning | Implemented |
| **Validation & RPC Client** | `@hono/zod-validator` (`zValidator`), `hono/validator`, `hono/cookie`, `pyris client` | Zero-Context validation + O(1) Zod v4 / validator RPC typegen | Implemented |
| **JSX & HTML SSR** | `hono/jsx`, `hono/html`, `Suspense`, `Context`, cross-file barrels, spread/dyn attrs | Direct HTML string-builder AOT + zero-closure loop unrolling | Implemented |
| **Cloudflare Workers** | `c.env`, `c.executionCtx.waitUntil`, `passThroughOnException`, `CacheStorage`, `proxy` | Direct `env` / `executionCtx` lowering in Zero-Context handlers | Implemented |
| **Error / 404** | `app.notFound(h)`, `app.onError(h)`, `HTTPException` | Laminar unified 404 fusion & `try/catch` error lowering | Implemented |
| **Dynamic Fallback** | Runtime-computed paths / conditional registrations | Hybrid runtime fallback + `W001` diagnostic (`--strict` error) | Implemented |
| **Tooling & Bundlers** | `pyris init`, `pyris build --watch`, `pyris dev`, `pyris client`, `pyris/vite`, `pyris/bun` | Transitive dependency watch/HMR + native Rust CLI | Implemented |

---

## 4. Crate & Package Layout

```text
crates/
├── pyris-compiler/
│   └── src/
│       ├── lib.rs                      # Public API (`compile_source`, `compile_file`, `CompileOutput`)
│       ├── project.rs                  # Multi-file module graph & transitive dependency collector
│       ├── analyzer.rs                 # Hono AST extraction (routes, middleware, sub-apps, validators)
│       ├── path.rs                     # Hono path grammar parser (Static / Param / Regex / Optional / Wildcard)
│       ├── ir.rs                       # Normalized AppIR, RouteIR, MiddlewareIR, ContextUsage
│       ├── trie.rs                     # Compiled segment trie builder
│       ├── client_gen.rs               # AOT typed RPC client generator (Zod v4 & validator AST inference)
│       ├── diagnostics.rs              # Structured warnings/errors with source spans
│       ├── sourcemap.rs                # VLQ Source Map v3 generator
│       ├── codegen/
│       │   ├── mod.rs                  # Top-level JS/ESM emitter & minifier integration
│       │   ├── analysis.rs             # Context usage analysis & helper/import tree-shaking
│       │   ├── dispatch.rs             # Method switch, static table, trie, and laminar 404 codegen
│       │   ├── inliner.rs              # Zero-Context sync/async handler, callback & `hono/cookie` inliner
│       │   ├── json_aot.rs             # Static & schema-specialized JSON AOT serializer
│       │   ├── middleware_fusion.rs    # Official (static/callback) & custom post-next() middleware fusion
│       │   └── runtime.rs              # Slim `__PyrisContext` & tree-shaken Web-Standards helpers
│       └── jsx_aot/
│           ├── mod.rs                  # JSX AOT entry points & unit tests
│           ├── discovery.rs            # Local & cross-file/barrel JSX component discovery
│           ├── env.rs                  # Prop binding environment & expression safety analysis
│           ├── compiler.rs             # JSX AST lowering (spread/dyn attrs, early returns, loop fusion)
│           └── renderer.rs             # HTML-escaped string builder & `hono/html` lowering
└── pyris-cli/
    └── src/
        └── main.rs                     # `pyris init`, `pyris build` (`--watch`), `pyris dev`, `pyris client`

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
- On each successful build, the CLI updates its tracked dependency list to include all resolved cross-directory imports (sub-apps, JSX components, barrel re-exports, and transitive non-inlined relative TS/JS utilities) in addition to the entry directory (and `.env` in `pyris dev`).
- Modifying or removing any tracked dependency triggers an atomic rebuild (and automatic worker respawn when non-inlined relative passthrough modules change so Bun/Node ESM caches never serve stale modules).
