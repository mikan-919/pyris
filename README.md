# Pyris

**Hono-compatible, ahead-of-time compiled web framework powered by a Rust (`oxc`) transpiler.**

Pyris lets you write standard [Hono](https://hono.dev/) TypeScript/TSX/JavaScript applications—including official middleware (`hono/cors`, `hono/etag`, `hono/bearer-auth`, `hono/basic-auth`, `hono/csrf`, `hono/secure-headers`, `hono/powered-by`, `hono/request-id`, `hono/validator`, `hono/cookie`, `hono/logger`, `hono/timing`, `hono/timeout`, `hono/jwt`, `hono/jwk`, `hono/compress`, `hono/cache`, `hono/pretty-json`, `hono/language`, `hono/method-not-allowed`, `hono/ip-restriction`, `hono/combine`, `hono/method-override`, `hono/trailing-slash`, `hono/body-limit`, `hono/accepts`, `hono/factory`, `hono/proxy`), `@hono/zod-validator`, `@hono/bun` (`serveStatic`, `createBunWebSocket`/`upgradeWebSocket`), `hono/jsx` SSR (`jsxRenderer`, async components), `hono/streaming` (`streamText`, `streamSSE`), `hono/client` (`hc<AppType>()`), `app.mount()`, and multi-file `app.route()`—and compiles routing tables, middleware pipelines, and context fast paths ahead of time into pure Web Standards, zero-overhead ESM `fetch(req)` handlers.

## Highlights

- **Drop-in Hono v5 Compatibility**: Parses `import { Hono } from "hono"` (or `"pyris"`), transpiles TypeScript & `hono/jsx` via `oxc`, preserves exact onion-model middleware order, `HTTPException`, `notFound`, `onError`, `basePath`, cross-file `route()`, chained `new Hono().get(...).post(...)` RPC apps, `c.req.routePath`/`matchedRoutes`, and compound params (`:id{[0-9]+}`, `:type?`, `:name.:ext`, `*`).
- **Universal Zero-Context AOT Compiler**:
  - Static routes compile into O(1) `switch (pathname)` tables with **Zero-Context inlining** and **compile-time JSON pre-serialization** for constant `c.json(...)` literals.
  - Dynamic routes compile into a zero-allocation `indexOf` + nested `switch` **Segment Trie** (O(depth), independent of route count).
  - Full control-flow & statement lifting inside Zero-Context handlers: `let`, loops (`for`/`for..of`/`while`), `switch`, `try`/`catch`, nested `c.*` rewriting, sync & `async` callbacks, dynamic keys (`c.req.query(k)`, `c.req.queries(k)`, `c.req.header(k)`, `c.req.param(k)`, `getCookie(c, k)`), dynamic `c.status(expr)`, dynamic header names `c.header(dynName, val)`, 3rd-arg/`ResponseInit` headers, conditional `if`/`else` mutations (`c.status`/`c.header`/`setCookie`/`deleteCookie`), handler-local `c.set`/`c.get`/`c.var`, and nested `c.executionCtx.waitUntil(...)`.
  - Official & custom middleware AOT fusion folds 20+ official Hono middlewares plus `@hono/zod-validator` and custom sync/async middlewares directly into Zero-Context dispatch and prunes unused imports.
  - Sync-first `fetch()` and sync-first middleware dispatch avoid `Promise` allocation on synchronous paths.
- **Optimization Diagnostics (`--stats` & `--explain`)**:
  - `pyris build app.ts --stats` prints Zero-Context coverage, middleware fusion ratio, `__PyrisContext` elimination status, pruned imports, and output size.
  - `pyris build app.ts --explain` breaks down every route (`[ZERO-CTX]` vs `[FALLBACK]`) and middleware (`[FUSED]` vs `[FALLBACK]`) with concrete fallback reasons—also available in machine-readable JSON via `--json --explain`.
- **JSX & `hono/html` AOT SSR Compiler**:
  - Compiles `hono/jsx` trees, `jsxRenderer` layouts, `hono/html` tagged templates + `raw()`, conditionals, early `if`-return branches, `<Comp {...props} />` spread props, static `style` objects, `.map()` & `.filter().map()` single-loop fusion, `async` & multi-`const` components, and **transitive cross-file + barrel re-export components** into direct string concatenation with automatic XSS escaping and dead `hono/jsx/jsx-runtime` pruning.
- **Ultra-Small Output (Tree-Shaking + `oxc_minifier` + Source Maps)**: Static usage analysis strips unused `Context`/`HonoRequest` helpers automatically (emitting zero context runtime for Zero-Context workers), `--minify` compresses output via `oxc_minifier` (0.75 KB / 0.45 KB gz for minimal Workers, 4.55 KB / 1.75 KB gz for full JSX SSR apps), and `--sourcemap` emits Source Map v3 (`.js.map`) files.
- **First-Class Vite & Bun Plugin Integration**: `pyris/vite` and `pyris/bun` invoke `pyris build --json --sourcemap` to forward Source Map v3 directly and register all resolved cross-file `app.route()` sub-apps & JSX/barrel files via `addWatchFile` / `watchFiles` for instant HMR rebuilds.
- **Zero-Config CLI via npm**: Installing `pyris` provides the `pyris` CLI binary (`npx pyris` / `bunx pyris`) with automatic on-demand caching of the native prebuilt binary from GitHub Releases.
- **Static-First with Safe Dynamic Fallback**: Dynamic/control-flow route registrations emit a `W001` diagnostic (error under `--strict`) and route safely via a minimal hybrid fallback without breaking compatibility.
- **Zero-Overhead Multi-File Composition**: Cross-file `app.route()` flattens sub-apps at build time with IIFE lexical scope isolation so local helpers never collide.

## Benchmarks (vs Hono v5 on Bun 1.4.4)

Both Hono and Pyris run the exact same TypeScript source with full status/body parity checks (`bun run bench` / `bun run bench:large`, 100,000 req/scenario):

### 20-Route Mixed App (`benchmarks/app.ts`)

| Scenario | Hono v5 (ops/s) | Pyris AOT (ops/s) | Speedup |
|---|---:|---:|---:|
| Static `/` (no mw) | 2,554,533 | **6,647,007** | **2.60x** |
| Static `/api/v1/health` (with mw, fused) | 517,958 | **3,924,849** | **7.58x** |
| Param `/users/:id` | 2,466,404 | **4,333,321** | **1.76x** |
| Regex `/posts/:id{[0-9]+}` | 2,071,825 | **4,294,091** | **2.07x** |
| Wildcard `/static/*` | 2,108,164 | **5,351,741** | **2.54x** |
| 404 Not Found | 1,089,960 | **4,364,993** | **4.00x** |

### 120-Dynamic-Route App (`benchmarks/bench-large.ts`)

| Scenario | Hono v5 (ops/s) | Pyris Segment Trie (ops/s) | Speedup |
|---|---:|---:|---:|
| First route (`res_0`) | 1,065,230 | **2,881,562** | **2.71x** |
| Middle route (`res_50`) | 1,006,803 | **3,328,970** | **3.31x** |
| Last route (`res_99`) | 944,551 | **3,693,619** | **3.91x** |
| Deep nested (`org_19`) | 813,278 | **2,566,663** | **3.16x** |
| 404 Not Found | 1,062,198 | **4,627,175** | **4.36x** |

### Middleware Pipeline Fusion (`benchmarks/bench-middleware.ts`, `bun run bench:mw`, 100,000 req/scenario)

| Scenario | Hono v5 (ops/s) | Pyris AOT (ops/s) | Speedup |
|---|---:|---:|---:|
| CORS + SecureHeaders (`GET`) | 206,800 | **2,167,263** | **10.48x** |
| CORS Preflight (`OPTIONS 204`) | 203,273 | **2,108,683** | **10.37x** |
| Custom Guard (`401` reject) | 297,381 | **2,218,777** | **7.46x** |
| CSRF + `POST` (`200`) | 242,156 | **1,490,240** | **6.15x** |
| Custom Guard + `HTTPException` (`200`) | 252,168 | **1,270,015** | **5.04x** |
| RequestId + `c.set`/`c.var` (`GET`) | 253,778 | **878,910** | **3.46x** |
| Async Auth Guard + Cookie (`200`) | 248,216 | **849,484** | **3.42x** |

### Real HTTP Server (`Bun.serve()`, `bun run bench:http`, concurrency=32, 16,000 req/scenario)

| Scenario | Hono v5 (req/s, p99) | Pyris AOT (req/s, p99) | Speedup |
|---|---:|---:|---:|
| `GET /` (static) | 44,797 (2.64ms) | 37,334 (3.15ms) | 0.83x |
| `GET /api/v1/health` (mw fused) | 25,968 (4.59ms) | **39,188** (3.45ms) | **1.51x** |
| `GET /users/42` (param) | 39,460 (4.14ms) | **48,495** (3.01ms) | **1.23x** |
| `GET /posts/98765` (regex) | 44,978 (2.51ms) | 44,260 (2.90ms) | 0.98x |
| `GET /does-not-exist` (404) | 37,759 (2.72ms) | **50,139** (2.39ms) | **1.33x** |

### JSX & `hono/html` SSR (`benchmarks/bench-jsx.ts`, 100,000 req/scenario)

| Scenario | Hono v5 (ops/s) | Pyris AOT (ops/s) | Speedup |
|---|---:|---:|---:|
| Static JSX | 178,349 | **3,590,265** | **20.13x** |
| Nested Component | 210,791 | **2,508,330** | **11.90x** |
| XSS Escape | 157,922 | **1,291,047** | **8.18x** |
| Conditional + Style + Expr | 175,459 | **1,499,584** | **8.55x** |
| List `.map()` (20 items) | 59,094 | **571,666** | **9.67x** |
| `jsxRenderer` Static | 118,418 | **3,645,808** | **30.79x** |
| `jsxRenderer` + Dynamic | 97,816 | **1,590,856** | **16.26x** |
| `jsxRenderer` + Custom Props | 105,734 | **1,794,989** | **16.98x** |
| `hono/html` + `raw()` | 537,421 | **2,270,432** | **4.22x** |

### Bundle Size Comparison (`bun run bench:size` / `bun run bench:jsx`, minified ESM + gzip)

| App | Hono v5 (raw / gzip) | Pyris `--minify` (raw / gzip) | Gzip Reduction |
|---|---:|---:|---:|
| Minimal Worker (2 routes) | 19.16 KB / 7.92 KB | **0.75 KB / 0.45 KB** | **-94.3%** |
| 20-Route Mixed App (`app.ts`) | 20.13 KB / 8.19 KB | **3.36 KB / 1.11 KB** | **-86.4%** |
| Cloudflare Worker Example | 19.67 KB / 8.13 KB | **2.56 KB / 1.13 KB** | **-86.2%** |
| JSX SSR App (`app-jsx.tsx`) | 54.01 KB / 20.67 KB | **4.55 KB / 1.75 KB** | **-91.5%** |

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
│   ├── pyris-compiler/    # oxc-based Rust analyzer, Segment Trie & ESM codegen
│   └── pyris-cli/         # `pyris` CLI binary (`build`, `--watch`, `--strict`, `--inspect`)
├── packages/
│   └── pyris/             # Hono-compatible TypeScript types + Bun & Vite plugins
├── benchmarks/            # Parity-checked Hono v5 vs Pyris benchmarks
├── examples/              # Basic & Cloudflare Workers examples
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
bun run bench:http       # Real HTTP server benchmark (Bun.serve) vs Hono v5
bun run bench:size       # Minified raw & gzip bundle size comparison vs Hono v5
bun run bench:jsx        # JSX & hono/html SSR benchmark + bundle size vs Hono v5
```

## License

MIT
