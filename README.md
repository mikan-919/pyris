# Pyris

**Hono-compatible, ahead-of-time compiled web framework powered by a Rust (`oxc`) transpiler.**

Pyris lets you write standard [Hono](https://hono.dev/) TypeScript/TSX/JavaScript applications—including official middleware (`hono/cors`, `hono/etag`, `hono/bearer-auth`, `hono/basic-auth`, `hono/csrf`, `hono/secure-headers`, `hono/powered-by`, `hono/request-id`, `hono/validator`, `hono/cookie`, `hono/logger`, `hono/timing`, `hono/timeout`, `hono/jwt`, `hono/jwk`, `hono/compress`, `hono/cache`, `hono/pretty-json`, `hono/language`, `hono/method-not-allowed`, `hono/ip-restriction`, `hono/combine`, `hono/method-override`, `hono/trailing-slash`, `hono/body-limit`, `hono/accepts`, `hono/factory`, `hono/proxy`), `@hono/zod-validator`, `@hono/bun` (`serveStatic`, `createBunWebSocket`/`upgradeWebSocket`), `hono/jsx` SSR (`jsxRenderer`, async components, `Suspense`, `createContext`/`useContext`), `hono/streaming` (`streamText`, `streamSSE`), `hono/client` (`hc<AppType>()`), `app.mount()`, and multi-file `app.route()`—and compiles routing tables, middleware pipelines, and context fast paths ahead of time into pure Web Standards, zero-overhead ESM `fetch(req)` handlers.

## Highlights

- **Drop-in Hono v5 Compatibility**: Parses `import { Hono } from "hono"` (or `"pyris"`), transpiles TypeScript & `hono/jsx` via `oxc`, preserves exact onion-model middleware order, `HTTPException`, `notFound`, `onError`, `basePath`, cross-file `route()`, chained `new Hono().get(...).post(...)` RPC apps, `c.req.routePath`/`matchedRoutes`, `%25`-preserving URI decoding, and compound params (`:id{[0-9]+}`, `:type?`, `:name.:ext`, `*`).
- **Universal Zero-Context AOT Compiler**:
  - Static routes compile into O(1) `switch (pathname)` tables (with a zero-slice fast path for `GET /`) with **Zero-Context inlining** and **compile-time JSON pre-serialization** for constant `c.json(...)` literals.
  - Dynamic routes compile into a zero-allocation `indexOf` + nested `switch` **Segment Trie** (O(depth), independent of route count).
  - Full control-flow & statement lifting inside Zero-Context handlers: `let`, loops (`for`/`for..of`/`while`), `switch`, `try`/`catch`, nested `c.*` rewriting, sync & `async` callbacks, dynamic keys (`c.req.query(k)`, `c.req.queries(k)`, `c.req.header(k)`, `c.req.param(k)`, `getCookie(c, k)`), dynamic `c.status(expr)`, dynamic header names `c.header(dynName, val)`, 3rd-arg/`ResponseInit` headers, conditional `if`/`else` mutations (`c.status`/`c.header`/`setCookie`/`deleteCookie`), handler-local `c.set`/`c.get`/`c.var`, and nested `c.executionCtx.waitUntil(...)`.
  - Official & custom middleware AOT fusion folds 20+ official Hono middlewares (including callback-configured `cors({ origin: fn })`, `csrf({ origin: fn, secFetchSite: fn })`, `bearerAuth({ verifyToken })`, and `basicAuth({ verifyUser })`), `@hono/zod-validator`, post-response combinations (`timing`, `logger`, `prettyJSON`, `etag`, `compress`), and custom sync/async `(c, next)` middlewares (including post-`await next()` `c.header(...)`, `c.res.status`/`c.res.headers.get(...)`, and timing/audit logic) directly into Zero-Context dispatch and unified 404 branches while pruning unused imports.
  - Sync-first `fetch()` and sync-first middleware dispatch avoid `Promise` allocation on synchronous paths and synchronous auth/header rejections.
- **AOT Typed RPC Client (`pyris client`)**:
  - Generates a zero-dependency TypeScript RPC client (`createClient(baseUrl)`) directly from `oxc` AST in O(1) time without running `tsc`, inferring both input schemas (`json`, `query`, `param`, `header`, `form`) and `c.req.valid(...)`-propagated response types from `@hono/zod-validator` (Zod v4 AST including `z.coerce.*`, `.default()`, `.transform()`, `.pipe()`, `union`/`discriminatedUnion`/`intersection`) and `hono/validator`.
- **Optimization Diagnostics & CI Gate (`--stats`, `--explain`, `--fail-on-fallback`)**:
  - `pyris build app.ts --stats` prints Zero-Context coverage, middleware fusion ratio, `__PyrisContext` elimination status, pruned imports, and output size.
  - `pyris build app.ts --explain` breaks down every route (`[ZERO-CTX]` vs `[FALLBACK]`) and middleware (`[FUSED]` vs `[FALLBACK]`) with concrete fallback reasons—also available in machine-readable JSON via `--json --explain` and enforceable in CI via `--fail-on-fallback`.
- **JSX & `hono/html` AOT SSR Compiler**:
  - Compiles `hono/jsx` trees, `jsxRenderer` layouts, `hono/html` tagged templates + `raw()`, conditionals, early `if`-return branches, `<Comp {...props} />` spread props, dynamic HTML attributes, static `style` objects, `.map()` & `.filter().map()` single-loop fusion, `async` & multi-`const` components, and **transitive cross-file + barrel re-export components** into direct string concatenation with automatic XSS escaping and dead `hono/jsx/jsx-runtime` pruning.
- **Ultra-Small Output (Tree-Shaking + `oxc_minifier` + Source Maps)**: Static usage analysis strips unused `Context`/`HonoRequest` helpers automatically (emitting zero context runtime for Zero-Context workers), `--minify` compresses output via `oxc_minifier` (0.76 KB / 0.46 KB gz for minimal Workers, 4.83 KB / 1.88 KB gz for full JSX SSR apps), and `--sourcemap` emits Source Map v3 (`.js.map`) files.
- **First-Class Vite & Bun Plugin Integration**: `pyris/vite` and `pyris/bun` invoke `pyris build --json --sourcemap` to forward Source Map v3 directly and register all resolved cross-file `app.route()` sub-apps, JSX/barrel files, and transitive relative TS utilities via `addWatchFile` / `watchFiles` for instant HMR rebuilds.
- **Zero-Config CLI via npm**: Installing `pyris` provides the `pyris` CLI binary (`npx pyris` / `bunx pyris`) with `init`, `dev`, `build`, and `client` subcommands plus automatic on-demand caching of the native prebuilt binary from GitHub Releases.
- **Static-First with Safe Dynamic Fallback**: Dynamic/control-flow route registrations emit a `W001` diagnostic (error under `--strict`) and route safely via a minimal hybrid fallback without breaking compatibility.
- **Zero-Overhead Multi-File Composition**: Cross-file `app.route()` flattens sub-apps at build time with selective IIFE lexical scope isolation so local helpers never collide while keeping non-conflicting routes 100% Zero-Context.

## Benchmarks (vs Hono v5 on Bun 1.4.4)

Both Hono (`hono@5.0.0`) and Pyris run the exact same TypeScript source with full status/header/body parity checks (`bun run bench` / `bun run bench:large`, 100,000 req/scenario):

### 20-Route Mixed App (`benchmarks/app.ts`)

| Scenario | Hono v5 (ops/s) | Pyris AOT (ops/s) | Speedup |
|---|---:|---:|---:|
| Static `/` (no mw) | 4,254,834 | **6,530,187** | **1.53x** |
| Static `/api/v1/health` (with mw, fused) | 532,812 | **3,436,099** | **6.45x** |
| Param `/users/:id` | 2,297,339 | **4,170,247** | **1.82x** |
| Nested 3 params | 946,994 | **1,734,938** | **1.83x** |
| Regex `/posts/:id{[0-9]+}` | 1,967,430 | **2,344,747** | **1.19x** |
| Wildcard `/static/*` | 1,831,346 | **4,846,151** | **2.65x** |
| 404 Not Found | 952,149 | **3,742,520** | **3.93x** |

### 120-Dynamic-Route App (`benchmarks/bench-large.ts`)

| Scenario | Hono v5 (ops/s) | Pyris Segment Trie (ops/s) | Speedup |
|---|---:|---:|---:|
| First route (`res_0`) | 909,970 | **2,570,393** | **2.82x** |
| Middle route (`res_50`) | 844,219 | **3,721,716** | **4.41x** |
| Last route (`res_99`) | 801,748 | **3,436,272** | **4.29x** |
| Deep nested (`org_19`) | 728,598 | **2,532,810** | **3.48x** |
| 404 Not Found | 1,003,736 | **4,268,521** | **4.25x** |

### Middleware Pipeline Fusion (`benchmarks/bench-middleware.ts`, `bun run bench:mw`, 100,000 req/scenario)

| Scenario | Hono v5 (ops/s) | Pyris AOT (ops/s) | Speedup |
|---|---:|---:|---:|
| CORS Preflight (`OPTIONS 204`) | 186,040 | **2,162,337** | **11.62x** |
| CORS + SecureHeaders (`GET`) | 189,614 | **2,090,942** | **11.03x** |
| Custom Guard + `HTTPException` (`200`) | 269,510 | **1,839,161** | **6.82x** |
| Custom Guard (`401` reject) | 359,912 | **2,200,496** | **6.11x** |
| CSRF + `POST` (`200`) | 296,495 | **1,770,190** | **5.97x** |
| RequestId + `c.set`/`c.var` (`GET`) | 271,495 | **1,359,031** | **5.01x** |
| Async Auth Guard + Cookie (`200`) | 255,257 | **990,703** | **3.88x** |

### Real HTTP Server (`Bun.serve()`, `bun run bench:http`, concurrency=32, 16,000 req/scenario, 3-round median)

| Scenario | Hono v5 (req/s, p99) | Pyris AOT (req/s, p99) | Speedup |
|---|---:|---:|---:|
| `GET /` (static) | 71,252 (1.05ms) | **74,818** (1.14ms) | **1.05x** |
| `GET /api/v1/health` (mw fused) | 41,578 (2.54ms) | **70,762** (1.06ms) | **1.70x** |
| `GET /users/42` (param) | 63,049 (1.79ms) | **70,179** (1.23ms) | **1.11x** |
| `GET /posts/98765` (regex) | 60,886 (2.15ms) | **69,736** (1.17ms) | **1.15x** |
| `GET /does-not-exist` (404) | 56,372 (2.06ms) | **72,208** (1.17ms) | **1.28x** |

### JSX & `hono/html` SSR (`benchmarks/bench-jsx.ts`, 100,000 req/scenario)

| Scenario | Hono v5 (ops/s) | Pyris AOT (ops/s) | Speedup |
|---|---:|---:|---:|
| Static JSX | 204,793 | **3,939,601** | **19.24x** |
| Nested Component | 225,680 | **2,394,229** | **10.61x** |
| XSS Escape | 177,624 | **980,786** | **5.52x** |
| Conditional + Style + Expr | 179,177 | **1,538,193** | **8.58x** |
| List `.map()` (20 items) | 60,921 | **481,734** | **7.91x** |
| `jsxRenderer` Static | 135,504 | **3,249,569** | **23.98x** |
| `jsxRenderer` + Dynamic | 106,047 | **1,304,865** | **12.30x** |
| `jsxRenderer` + Custom Props | 118,027 | **1,471,110** | **12.46x** |
| `hono/html` + `raw()` | 487,955 | **1,730,433** | **3.55x** |

### Bundle Size Comparison (`bun run bench:size` / `bun run bench:jsx`, minified ESM + gzip)

| App | Hono v5 (raw / gzip) | Pyris `--minify` (raw / gzip) | Gzip Reduction |
|---|---:|---:|---:|
| Minimal Worker (2 routes) | 19.16 KB / 7.92 KB | **0.76 KB / 0.46 KB** | **-94.2%** |
| 20-Route Mixed App (`app.ts`) | 20.13 KB / 8.19 KB | **3.61 KB / 1.19 KB** | **-85.4%** |
| Cloudflare Worker Example | 19.67 KB / 8.13 KB | **2.88 KB / 1.25 KB** | **-84.6%** |
| JSX SSR App (`app-jsx.tsx`) | 54.01 KB / 20.67 KB | **4.83 KB / 1.88 KB** | **-90.9%** |

## CLI & Integrations

```bash
# Scaffold a new 100% Zero-Context Hono v5 + Pyris project (cloudflare | bun | node)
bunx pyris init my-app
# or
npx pyris init my-app --template bun

# Install in an existing Hono project (TypeScript types & Bun/Vite plugins)
npm install -D pyris
# or
bun add -d pyris

# Run a live auto-rebuilding local dev server (Bun or Node.js)
bunx pyris dev src/index.ts --port 3000

# Build a Hono entry file ahead of time (with optional minification & source map)
bunx pyris build src/index.ts -o dist/index.js --minify --sourcemap

# Generate a zero-dependency typed RPC client (infers Zod v4 & validator schemas + responses)
bunx pyris client src/index.ts -o src/rpc-client.ts

# Diagnose Zero-Context optimization coverage, per-route fallback reasons, or enforce CI gate
bunx pyris build src/index.ts --stats
bunx pyris build src/index.ts --explain
bunx pyris build src/index.ts -o dist/index.js --minify --fail-on-fallback

# Inspect extracted routes/middlewares, watch for changes, or disallow dynamic fallback
bunx pyris build src/index.ts -o dist/index.js --inspect --watch --strict
```

Prebuilt binaries for Linux (`gnu` / static `musl`), macOS (`arm64` / `x86_64`), and Windows are published automatically on [GitHub Releases](https://github.com/mikan-919/pyris/releases).

- **Bun Plugin**: `import { pyrisPlugin } from "pyris/bun"`
- **Vite / Rolldown Plugin**: `import { pyrisVitePlugin } from "pyris/vite"`
- **Starters**: [`examples/cloudflare-workers/`](examples/cloudflare-workers/), [`examples/bun/`](examples/bun/), [`examples/node/`](examples/node/)

## Repository Layout

```text
pyris/
├── crates/
│   ├── pyris-compiler/    # oxc-based Rust analyzer, Segment Trie, ESM & RPC client codegen
│   └── pyris-cli/         # `pyris` CLI binary (`init`, `dev`, `build`, `client`)
├── packages/
│   └── pyris/             # Hono-compatible TypeScript types + Bun & Vite plugins
├── benchmarks/            # Parity-checked Hono v5 vs Pyris benchmarks
├── examples/              # Basic, Bun, Node & Cloudflare Workers examples
└── tests/e2e/             # Differential Hono parity, middleware, validator & multi-file suites
```

## Documentation

- [Architecture & Hono Compatibility Specification](docs/ARCHITECTURE.md)
- [Migrating from Hono to Pyris](docs/MIGRATION.md)
- [Changelog](CHANGELOG.md)

## Development

```bash
cargo test --workspace   # Rust unit tests
bun run test:e2e         # Full E2E + differential Hono v5 parity suite
bun run bench            # 20-route in-process benchmark vs Hono v5
bun run bench:large      # 120-dynamic-route Segment Trie benchmark vs Hono v5
bun run bench:mw         # Middleware pipeline fusion benchmark vs Hono v5
bun run bench:http       # Real HTTP server benchmark (Bun.serve) vs Hono v5
bun run bench:size       # Minified raw & gzip bundle size comparison vs Hono v5
bun run bench:jsx        # JSX & hono/html SSR benchmark + bundle size vs Hono v5
```

## License

MIT
