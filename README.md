# Pyris

**Hono-compatible, ahead-of-time compiled web framework powered by a Rust (`oxc`) transpiler.**

Pyris lets you write standard [Hono](https://hono.dev/) TypeScript/TSX/JavaScript applications—including official middleware (`hono/cors`, `hono/etag`, `hono/bearer-auth`, `hono/secure-headers`, `hono/validator`, `hono/cookie`, `hono/logger`, `hono/timing`, `hono/timeout`, `hono/jwt`, `hono/compress`), `@hono/zod-validator`, `@hono/bun` (`serveStatic`, `createBunWebSocket`/`upgradeWebSocket`), `hono/jsx` SSR (`jsxRenderer`, async components), `hono/streaming` (`streamText`, `streamSSE`), `hono/client` (`hc<AppType>()`), `app.mount()`, and multi-file `app.route()`—and compiles routing tables, middleware pipelines, and context fast paths ahead of time into zero-overhead ESM `fetch(req)` handlers.

## Highlights

- **Drop-in Hono Compatibility**: Parses `import { Hono } from "hono"` (or `"pyris"`), transpiles TypeScript & `hono/jsx` via `oxc`, preserves exact onion-model middleware order, `HTTPException`, `notFound`, `onError`, `basePath`, cross-file `route()`, chained `new Hono().get(...).post(...)` RPC apps, `c.req.routePath`/`matchedRoutes`, and compound params (`:id{[0-9]+}`, `:type?`, `:name.:ext`, `*`).
- **Ahead-of-Time Compiled Dispatch**:
  - Static routes compile into O(1) `switch (pathname)` tables with **Zero-Context inlining** (including `async` handlers with `await c.req.json()`/`text()`, `c.env`, `c.executionCtx.waitUntil()`, standalone `await`, `hono/cookie`, `throw new HTTPException(...)`, and interleaved guards) and **compile-time JSON pre-serialization** for constant `c.json(...)` literals.
  - Dynamic routes compile into a zero-allocation `indexOf` + nested `switch` **Segment Trie** (O(depth), independent of route count).
  - Official & custom middleware AOT fusion folds `poweredBy()`, `secureHeaders({ ... })`, `cors({ ... })` (including `OPTIONS` preflight & array origins), `bearerAuth()`, `basicAuth()`, `csrf()`, `requestId()`, `@hono/zod-validator` (`json`/`query`/`param`/`header`/`cookie`), and custom sync/async middlewares (`c.set` → `c.get`/`c.var` promotion, local `const` alpha-renaming, early-return & `HTTPException` guards) directly into Zero-Context dispatch and prunes unused imports.
  - Sync-first `fetch()` and sync-first middleware dispatch avoid `Promise` allocation on synchronous paths.
- **JSX & `hono/html` AOT SSR Compiler**:
  - Compiles `hono/jsx` trees, `jsxRenderer` layouts, `hono/html` tagged templates + `raw()`, conditionals, early `if`-return branches, `<Comp {...props} />` spread props, static `style` objects, `.map()` & `.filter().map()` single-loop fusion, `async` & multi-`const` components, and **transitive cross-file + barrel re-export components** into direct string concatenation with automatic XSS escaping and dead `hono/jsx/jsx-runtime` pruning.
- **Ultra-Small Output (Tree-Shaking + `oxc_minifier` + Source Maps)**: Static usage analysis strips unused `Context`/`HonoRequest` helpers automatically (emitting zero context runtime for trivial workers), `--minify` compresses output via `oxc_minifier` (< 1 KB for minimal Workers, ~4.7 KB / 1.82 KB gz for full JSX SSR apps), and `--sourcemap` emits Source Map v3 (`.js.map`) files.
- **First-Class Vite & Bun Plugin Integration**: `pyris/vite` and `pyris/bun` invoke `pyris build --json --sourcemap` to forward Source Map v3 directly and register all resolved cross-file `app.route()` sub-apps & JSX/barrel files via `addWatchFile` / `watchFiles` for instant HMR rebuilds.
- **Zero-Config CLI via npm**: Installing `pyris` provides the `pyris` CLI binary (`npx pyris` / `bunx pyris`) with automatic on-demand caching of the native prebuilt binary from GitHub Releases.
- **Static-First with Safe Dynamic Fallback**: Dynamic/control-flow route registrations emit a `W001` diagnostic (error under `--strict`) and route safely via a minimal hybrid fallback without breaking compatibility.
- **Zero-Overhead Multi-File Composition**: Cross-file `app.route()` flattens sub-apps at build time with IIFE lexical scope isolation so local helpers never collide.

## Benchmarks (vs Hono v5.0.0 on Bun 1.4.4)

Both Hono and Pyris run the exact same TypeScript source with full status/body parity checks (`bun run bench` / `bun run bench:large`, 100,000 req/scenario):

### 20-Route Mixed App (`benchmarks/app.ts`)

| Scenario | Hono v5 (ops/s) | Pyris AOT (ops/s) | Speedup |
|---|---:|---:|---:|
| Static `/` (no mw) | 3,541,639 | **4,419,738** | **1.25x** |
| Static `/api/v1/health` (with mw, fused) | 386,775 | **2,154,482** | **5.57x** |
| Param `/users/:id` | 1,831,490 | **3,016,027** | **1.65x** |
| Regex `/posts/:id{[0-9]+}` | 1,711,149 | **2,570,662** | **1.50x** |
| 404 Not Found | 835,818 | **3,186,137** | **3.81x** |

### 120-Dynamic-Route App (`benchmarks/bench-large.ts`)

| Scenario | Hono v5 (ops/s) | Pyris Segment Trie (ops/s) | Speedup |
|---|---:|---:|---:|
| First route (`res_0`) | 1,137,215 | **3,149,031** | **2.77x** |
| Middle route (`res_50`) | 1,029,100 | **3,661,672** | **3.56x** |
| Last route (`res_99`) | 967,505 | **3,007,438** | **3.11x** |
| Deep nested (`org_19`) | 818,565 | **2,722,200** | **3.33x** |
| 404 Not Found | 1,106,631 | **4,557,292** | **4.12x** |

### Middleware Pipeline Fusion (`benchmarks/bench-middleware.ts`, `bun run bench:mw`, 100,000 req/scenario)

| Scenario | Hono v5 (ops/s) | Pyris AOT (ops/s) | Speedup |
|---|---:|---:|---:|
| CORS + SecureHeaders (`GET`) | 189,880 | **2,289,041** | **12.06x** |
| CORS Preflight (`OPTIONS 204`) | 193,087 | **2,128,903** | **11.03x** |
| Custom Guard (`401` reject) | 312,358 | **1,925,115** | **6.16x** |
| CSRF + `POST` (`200`) | 270,197 | **1,635,575** | **6.05x** |
| Custom Guard + `HTTPException` (`200`) | 268,377 | **1,456,831** | **5.43x** |
| Async Auth Guard + Cookie (`200`) | 217,604 | **884,609** | **4.07x** |
| RequestId + `c.set`/`c.var` (`GET`) | 248,930 | **870,158** | **3.50x** |

### Real HTTP Server (`Bun.serve()`, `bun run bench:http`, concurrency=32, 16,000 req/scenario)

| Scenario | Hono v5 (req/s, p99) | Pyris AOT (req/s, p99) | Speedup |
|---|---:|---:|---:|
| `GET /` (static) | 44,797 (2.64ms) | 37,334 (3.15ms) | 0.83x |
| `GET /api/v1/health` (mw fused) | 25,968 (4.59ms) | **39,188** (3.45ms) | **1.51x** |
| `GET /users/42` (param) | 39,460 (4.14ms) | **48,495** (3.01ms) | **1.23x** |
| `GET /posts/98765` (regex) | 44,978 (2.51ms) | 44,260 (2.90ms) | 0.98x |
| `GET /does-not-exist` (404) | 37,759 (2.72ms) | **50,139** (2.39ms) | **1.33x** |

### JSX & `hono/html` SSR (`benchmarks/bench-jsx.ts`, 100,000 req/scenario)

| Scenario | Pyris AOT (ops/s) | Speedup vs Hono v5 |
|---|---:|---:|
| Static JSX | **2,214,978** | **15.12x** |
| Nested Component | **1,277,695** | **9.59x** |
| XSS Escape | **720,145** | **6.26x** |
| Conditional + Style + Expr | **896,715** | **7.58x** |
| List `.map()` (20 items) | **245,420** | **6.21x** |
| `jsxRenderer` Static | **1,983,820** | **24.63x** |
| `jsxRenderer` + Dynamic | **825,779** | **12.50x** |
| `jsxRenderer` + Custom Props | **915,961** | **11.15x** |
| `hono/html` + `raw()` | **1,176,398** | **3.11x** |

### Bundle Size Comparison (`bun run bench:size` / `bun run bench:jsx`, minified ESM + gzip)

| App | Hono v5 (raw / gzip) | Pyris `--minify` (raw / gzip) | Gzip Reduction |
|---|---:|---:|---:|
| Minimal Worker (2 routes) | 19.16 KB / 7.92 KB | **0.91 KB / 0.50 KB** | **-93.7%** |
| Cloudflare Worker Example | 19.25 KB / 7.97 KB | **3.32 KB / 1.32 KB** | **-83.4%** |
| 20-Route Mixed App (`app.ts`) | 20.13 KB / 8.19 KB | **7.91 KB / 2.30 KB** | **-71.9%** |
| JSX SSR App (`app-jsx.tsx`) | 54.01 KB / 20.67 KB | **4.72 KB / 1.82 KB** | **-91.2%** |

## CLI & Integrations

```bash
# Install TypeScript types & Bun/Vite plugins
npm install pyris
# or
bun add pyris

# Run a live auto-rebuilding local dev server (Bun or Node.js)
bunx pyris dev src/index.ts --port 3000

# Build a Hono entry file ahead of time (with optional minification & source map)
bunx pyris build src/index.ts -o dist/index.js --minify --sourcemap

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
