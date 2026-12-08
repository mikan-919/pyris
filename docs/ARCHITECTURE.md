# Pyris Architecture & Hono Compatibility Specification

Pyris is an ahead-of-time (AOT) compiler for [Hono](https://hono.dev/)-compatible TypeScript/JavaScript applications, written in Rust on top of `oxc`.

Its goal is twofold:
1. **Full Hono API Compatibility**: Existing Hono code works with minimal or zero changes.
2. **Ahead-of-Time Compiled Execution**: Route trees, middleware chains, `basePath`/`route()` composition, and `Context` usage are resolved at build time into flat, zero-overhead JavaScript `fetch(req, env, executionCtx)` handlers.

---

## 1. Core Design Principles

### 1.1 Static-First with Safe Dynamic Fallback
To guarantee 100% Hono compatibility while still maximizing AOT performance, Pyris separates route/middleware registrations into two tiers:
- **Static Tier (Fast Path)**: Paths and compositions resolvable at compile time (string literals, constant expressions, static `import`ed sub-apps). Compiled directly into specialized `switch`/segment-trie dispatch code with pre-bound middleware pipelines.
- **Dynamic Fallback Tier**: Patterns that inherently depend on runtime state (e.g., routes registered inside loops over runtime arrays, dynamically computed paths). Instead of failing compilation by default, Pyris emits a diagnostic warning (or error under `--strict`) and falls back to a tiny runtime router only for those dynamic entries.

### 1.2 Preserve Hono's Exact Execution Semantics
AOT compilation must never alter observable Hono behavior:
- **Onion Model**: Middleware runs in exact registration order before and after downstream handlers (`await next()`).
- **Multi-Match & Fallthrough**: Multiple matching middleware and handlers execute in order; if a handler invokes `next()`, control continues to the next matching handler (including `404` `notFound` if none returns a `Response`).
- **Error Handling**: Exceptions thrown in handlers or middleware propagate to the nearest `onError` handler (or default 500 handler).
- **Web Standard I/O**: Generated bundles target standard `Request` / `Response` (`fetch(req, env, ctx)`), running natively on Cloudflare Workers, Bun, Deno, and Node.js.

### 1.3 Minimal Runtime Footprint
Generated output contains only the helpers actually referenced by the application (e.g., if no route reads query strings or cookies, query/cookie helpers are not emitted).

---

## 2. Compilation Pipeline

```text
Source (.ts / .tsx / .js)
  │
  ▼
[Stage 1: Parse & Module Graph]  (oxc_parser + oxc_semantic + resolver)
  │  AST, symbol table, static import graph, TypeScript stripping
  ▼
[Stage 2: Hono Static Analyzer]  (pyris-compiler::analyzer)
  │  Track `new Hono()`, chains, `basePath()`, `route()`, `use()`, `notFound()`, `onError()`
  ▼
[Stage 3: Route IR & Optimizer]  (pyris-compiler::ir + router_opt)
  │  Normalize paths, resolve middleware-per-route, build static map + segment trie,
  │  analyze Context method usage for tree-shaking
  ▼
[Stage 4: Code Generator]        (pyris-compiler::codegen + oxc_codegen)
  │  Emit specialized `fetch()` dispatcher, inlined handler wrappers, minimal Context
  ▼
[Stage 5: Diagnostics & Output]  (pyris-compiler::diagnostics)
     Emit compiled JS bundle, source maps, and compile-time warnings/errors
```

### Stage 1: Parse & Module Graph (`oxc`)
- Uses `oxc_parser` and `oxc_semantic` for full TypeScript/JSX/ESM AST parsing and scope/symbol resolution.
- Resolves static `import` / `export` graphs so sub-apps defined in separate files (`import usersApp from './routes/users'; app.route('/users', usersApp)`) are merged into a single static route graph.
- Strips TypeScript types via `oxc_transformer` / `oxc_codegen` when emitting JS.

### Stage 2: Hono Static Analyzer
Identifies and traces `Hono` instances:
- Recognizes `import { Hono } from 'hono'` and `import { Hono } from 'pyris'`.
- Tracks instance bindings, method chaining (`app.get('/a', h1).post('/b', h2)`), and `basePath('/api/v1')`.
- Recursively flattens `app.route('/prefix', subApp)` by prefixing child routes and scoping child middleware/error handlers accurately.
- Classifies each registration as **Static** or **Dynamic** (triggering fallback + diagnostic).

### Stage 3: Route IR & Optimization

#### Path Normalization & Pattern Grammar
Every Hono path pattern is parsed into typed segments:
| Pattern | Segment Kind | Example |
|---|---|---|
| `/users` | `Static("users")` | Exact segment match |
| `/:id` | `Param { name: "id", regex: None, optional: false }` | Captures single segment |
| `/:id{[0-9]+}` | `Param { name: "id", regex: Some("^[0-9]+$"), optional: false }` | Regex-constrained param |
| `/:id?` | `Param { name: "id", regex: None, optional: true }` | Optional trailing segment |
| `/*` | `Wildcard` | Matches remaining path |

#### Multi-Tier Dispatch Compilation
1. **Method Switch**: Top-level `switch (req.method)` (with `ALL` and `HEAD`→`GET` semantics preserved).
2. **Exact Static Table**: Routes with only static segments compile to a flat `switch (pathname)` (V8/JSC jump-table friendly, O(1) dispatch, zero allocations).
3. **Compiled Segment Trie**: Parameterized and wildcard routes compile into nested `indexOf('/', pos)` / `slice()` decision trees—avoiding runtime `RegExp` execution except for explicit `:param{regex}` constraints (which are hoisted as module-level `const _re_N = /^...$/`).
4. **Pre-Bound Middleware Pipelines**: Instead of matching `app.use('/api/*', mw)` dynamically on every request, the compiler computes the exact ordered handler chain `[mw1, mw2, routeHandler]` for each route at compile time.
   - If a route has 0 middleware: direct function call (`return h0(c)`), avoiding `compose()` and `Promise` allocation overhead.
   - If a route has N middleware: specialized unrolled or lightweight `compose` chain.

#### Context Usage Analysis (Tree-Shaking)
The analyzer inspects handler bodies for `c.*` accesses:
- Tracks whether `c.req.param()`, `c.req.query()`, `c.header()`, `c.status()`, `c.get()/c.set()`, `c.env`, `c.executionCtx`, etc. are used.
- Allows emitting a slim `Context` class tailored to the application (or directly inlining trivial `c.text("ok")` → `new Response("ok")` when no response-mutating middleware applies).

### Stage 4: Code Generation
Emits clean, readable, tree-shakeable ESM:
- Module-level hoisted handlers, regexes, and minimal `Context` implementation.
- Exported `app` object with `{ fetch(request, env, executionCtx) }` matching Hono's export shape (compatible with Cloudflare Workers `export default app`, `Bun.serve(app)`, etc.).

### Stage 5: Diagnostics
Compile-time checks with source spans (`oxc_span`):
- `W001`: Dynamic route/middleware registration detected (falling back to runtime router).
- `W002`: Shadowed / unreachable route detected (e.g., `/*` registered before `/users`).
- `E001`: Invalid Hono path pattern syntax (e.g., malformed regex constraint).

---

## 3. Hono Compatibility Matrix

| Feature Area | API / Behavior | AOT Optimization Strategy | Target Phase |
|---|---|---|---|
| **Core App** | `new Hono({ strict })` | Track instance & trailing-slash option | v0.1 |
| **HTTP Methods** | `get`, `post`, `put`, `delete`, `patch`, `options`, `all`, `on` | Top-level method switch + static dispatch | v0.1 |
| **Chaining** | `app.get(...).post(...)` | Fluent receiver tracking in analyzer | v0.1 |
| **Path Params** | Static, `:param`, `*` | Static `switch` + `indexOf` segment trie | v0.1 |
| **Advanced Paths** | `:param{regex}`, `:param?`, multi-param segments | Hoisted `RegExp` + optional branch expansion | v0.2 |
| **Middleware** | `app.use(path, ...mw)`, onion `await next()` | Static per-route middleware resolution & unrolling | v0.1 |
| **Composition** | `app.route(path, subApp)`, `app.basePath(path)` | Compile-time route graph flattening (cross-file) | v0.2 |
| **Error / 404** | `app.notFound(h)`, `app.onError(h)` | Compiled fallback branch & `try/catch` wrapper | v0.1 |
| **Context Core** | `c.text`, `c.json`, `c.html`, `c.body`, `c.redirect`, `c.notFound` | Minimal `Context` + trivial response inlining | v0.1 |
| **Context State** | `c.header`, `c.status`, `c.set`, `c.get`, `c.var`, `c.res`, `c.finalized` | Lazy header/map allocation only when used | v0.2 |
| **HonoRequest** | `c.req.raw`, `param`, `query`, `queries`, `header`, `json`, `text`, `arrayBuffer`, `blob`, `formData`, `parseBody`, `valid` | Lazy URL/query parsing; pre-extracted params object | v0.1–v0.2 |
| **Testing Helper** | `app.request(input, init, env)` | Thin wrapper over compiled `app.fetch` | v0.1 |
| **Dynamic Fallback** | Runtime-computed paths / conditional `app.get` | Hybrid runtime fallback + diagnostic warning | v0.3 |
| **Built-in Middleware** | `hono/cors`, `hono/logger`, `hono/basic-auth`, `hono/jwt`, `hono/etag`, etc. | Compatible as standard `MiddlewareHandler`s | v0.3 |
| **Validation & RPC** | `hono/validator`, `hono/client` (`hc`) type inference | Preserve TS route types; optional AOT RPC stub gen | v0.4 / v1.0 |
| **Bundler Plugins** | Vite / Rolldown / Bun / Wrangler integration | Native Rust CLI + JS plugin wrappers | v0.3–v1.0 |

---

## 4. Crate & Module Layout

```text
crates/
├── pyris-compiler/
│   └── src/
│       ├── lib.rs           # Public compile API (`compile_source`, `compile_project`)
│       ├── diagnostics.rs   # Structured warnings/errors with source spans
│       ├── parser.rs        # oxc_parser + oxc_semantic wrapper
│       ├── analyzer.rs      # Hono AST extraction (routes, middleware, sub-apps, options)
│       ├── path.rs          # Hono path grammar parser (Static / Param / Regex / Optional / Wildcard)
│       ├── ir.rs            # Normalized AppIR, RouteIR, MiddlewareIR, ContextUsage
│       ├── router_opt.rs    # Static table + Segment Trie builder & middleware binding
│       └── codegen.rs       # Specialized JS/ESM emitter + minimal Context runtime
└── pyris-cli/
    └── src/
        └── main.rs          # `pyris build <entry> [--out <file>] [--strict] [--inspect]`
```

---

## 5. Implementation Roadmap

### Phase 1 (v0.1): Single-File End-to-End Compiler
1. Add `oxc` crates (`oxc_allocator`, `oxc_ast`, `oxc_parser`, `oxc_span`, `oxc_codegen`) to `crates/pyris-compiler`.
2. Implement `path.rs` (Hono path pattern parser) and `ir.rs`.
3. Implement `analyzer.rs` for single-file `new Hono()`, HTTP methods, chaining, `use()`, `notFound()`, `onError()`.
4. Implement `router_opt.rs` (static `switch` + segment trie + per-route middleware chain resolution).
5. Implement `codegen.rs` emitting runnable ESM with minimal `Context` and `app.fetch` / `app.request`.
6. Wire `pyris build <entry> -o <out>` in `pyris-cli` and verify E2E with Bun tests against real Hono semantics.

### Phase 2 (v0.2): Multi-File Graph & Full Routing Grammar
- Cross-file `app.route()` & `app.basePath()` resolution.
- `:param{regex}`, `:param?`, and `strict: false` trailing-slash handling.
- Complete `Context` & `HonoRequest` surface (`c.header`, `c.status`, `c.set`/`c.get`, `c.res`, `c.req.query`/`header`/`json`).

### Phase 3 (v0.3): Hybrid Fallback & Bundler Integration
- Dynamic fallback router for non-static registrations + `--strict` diagnostic mode.
- Compatibility test suite ported from Hono's official test cases.
- Vite / Bun / Wrangler build plugin integration.
