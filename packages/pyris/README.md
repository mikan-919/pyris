# Pyris

**Hono-compatible, ahead-of-time compiled web framework powered by a Rust (`oxc`) transpiler.**

Pyris lets you write standard [Hono](https://hono.dev/) TypeScript/TSX/JavaScript applications—including official middleware (`hono/cors`, `hono/etag`, `hono/bearer-auth`, `hono/secure-headers`, `hono/validator`, `hono/cookie`, `hono/logger`, `hono/timing`, `hono/timeout`, `hono/jwt`), `hono/jsx` SSR (`jsxRenderer`, async components), `hono/streaming` (`streamText`, `streamSSE`), `hono/client` (`hc<AppType>()`), and multi-file `app.route()`—and compiles routing tables, middleware pipelines, and context fast paths ahead of time into zero-overhead ESM `fetch(req)` handlers.

## Highlights

- **Drop-in Hono Compatibility**: Parses `import { Hono } from "hono"` (or `"pyris"`), transpiles TypeScript & `hono/jsx` via `oxc`, preserves exact onion-model middleware order, `HTTPException`, `notFound`, `onError`, `basePath`, cross-file `route()`, chained `new Hono().get(...).post(...)` RPC apps, `c.req.routePath`/`matchedRoutes`, and compound params (`:id{[0-9]+}`, `:type?`, `:name.:ext`, `*`).
- **Ahead-of-Time Compiled Dispatch**:
  - Static routes compile into O(1) `switch (pathname)` tables with **Zero-Context inlining** and **compile-time JSON pre-serialization** for constant `c.json(...)` literals.
  - Dynamic routes compile into a zero-allocation `indexOf` + nested `switch` **Segment Trie** (O(depth), independent of route count).
  - Sync-first `fetch()` and sync-first middleware dispatch avoid `Promise` allocation on synchronous paths.
- **Ultra-Small Output (Tree-Shaking + `oxc_minifier` + Source Maps)**: Static usage analysis strips unused `Context`/`HonoRequest` helpers automatically (emitting zero context runtime for trivial workers), `--minify` compresses output via `oxc_minifier` (< 1 KB for minimal Workers, ~3.3 KB for full dynamic Workers), and `--sourcemap` emits Source Map v3 (`.js.map`) files.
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
| First route (`res_0`) | 948,075 | **1,359,522** | **1.43x** |
| Middle route (`res_50`) | 791,216 | **2,584,172** | **3.27x** |
| Last route (`res_99`) | 950,379 | **2,813,473** | **2.96x** |
| Deep nested (`org_19`) | 756,649 | **1,749,180** | **2.31x** |
| 404 Not Found | 883,206 | **3,285,172** | **3.72x** |

## CLI & Integrations

```bash
# Install TypeScript types & Bun/Vite plugins
npm install pyris
# or
bun add pyris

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
bun run bench            # 20-route benchmark vs Hono v5
bun run bench:large      # 120-dynamic-route Segment Trie benchmark vs Hono v5
```

## License

MIT
