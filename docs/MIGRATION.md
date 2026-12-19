# Migrating from Hono to Pyris

Pyris is a drop-in ahead-of-time (AOT) compiler for **Hono v5** applications. You keep writing standard Hono TypeScript/JSX (`import { Hono } from "hono"`), and Pyris compiles your routes, middlewares, validators, and JSX SSR templates into a pure Web Standards `fetch(req, env, executionCtx)` module.

> **Starting a new project?** Scaffold a ready-to-run 100% Zero-Context starter directly with `npx pyris init my-app` (supports `--template cloudflare|bun|node`).

## 1. Install Pyris

```bash
npm install -D pyris
# or
bun add -d pyris
```

No changes to your `import { Hono } from "hono"` source code are required.

## 2. Build & Inspect Optimization Coverage

Compile your existing entry file with `--explain` to see which routes and middlewares are compiled to Zero-Context and why any fallback occurred:

```bash
npx pyris build src/index.ts -o dist/index.js --minify --explain
```

Example output:

```text
pyris: compiled `src/index.ts` -> `dist/index.js` (20 routes, 3 middlewares)
pyris: optimization summary
  Zero-Context routes : 20/20 (100.0%)
  Fused middlewares   : 3/3 (100.0%)
  __PyrisContext      : eliminated
  Pruned imports      : 4
  Output size         : 3.61 KB (3696 bytes)
```

## 3. Generate a Zero-Dependency Typed RPC Client (`pyris client`)

If you use `hc<AppType>()` or want O(1) client type generation without complex `tsc` inference chains, generate a standalone typed client directly from your entry file:

```bash
npx pyris client src/index.ts -o src/rpc-client.ts
```

`pyris client` automatically infers input schemas (`json`, `query`, `param`, `header`, `form`) from `@hono/zod-validator` (Zod v4 AST, including `z.coerce.*`, `.default()`, `.transform()`, `.pipe()`, and unions) and `hono/validator`, and propagates `c.req.valid(...)` into typed JSON responses.

## 4. Integrate with Your Dev & Build Tooling

### CLI Development Server (Zero-Downtime Hot Reload)
```bash
npx pyris dev src/index.ts --port 3000
```

### Vite Plugin (`pyris/vite`)
```ts
import { defineConfig } from "vite";
import { pyrisVitePlugin } from "pyris/vite";

export default defineConfig({
  plugins: [pyrisVitePlugin({ entry: "src/index.ts" })],
});
```

### Bun Plugin (`pyris/bun`)
```ts
import { pyrisPlugin } from "pyris/bun";

await Bun.build({
  entrypoints: ["src/index.ts"],
  outdir: "./dist",
  plugins: [pyrisPlugin()],
});
```

### Cloudflare Workers (`wrangler.toml`)
Point `main` to the compiled output (`dist/index.js`) and run `pyris build src/index.ts -o dist/index.js --minify` as your build step. `c.env` and `c.executionCtx.waitUntil(...)` compile directly to native Worker arguments with zero Node/Bun globals.

## 5. Guarding Against Regressions in CI

Add `--fail-on-fallback` to your CI build script so any PR that accidentally introduces a runtime Context fallback fails immediately with a per-route explanation:

```bash
npx pyris build src/index.ts -o dist/index.js --minify --fail-on-fallback
```

Combine with `--json` for machine-readable reporting in CI dashboards:

```bash
npx pyris build src/index.ts --json --stats --fail-on-fallback
```

## 6. Common Patterns for 100% Zero-Context

Pyris v1.1+ fuses static and callback-configured official middlewares (`cors({ origin: fn })`, `csrf({ origin: fn, secFetchSite: fn })`, `bearerAuth({ verifyToken })`, `basicAuth({ verifyUser })`), post-response combinations (`timing`, `logger`, `prettyJSON`, `etag`, `compress`), and custom `(c, next)` middlewares—including post-`await next()` `c.header(...)`, `c.res.status` / `c.res.headers.get(...)`, and audit/timing blocks—into 100% Zero-Context code out of the box.

Even when a route falls back to `__PyrisContext`, Pyris preserves 100% Hono v5 semantics. If `--explain` flags a fallback on a hot path, these adjustments typically unlock Zero-Context immediately:

| Fallback Reason | Recommended Adjustment |
|---|---|
| `handler reads or mutates c.res directly` | In route handlers, return a `Response` directly or use `c.header(...)` / `c.status(...)` + `c.json(...)` / `c.text(...)`. (Reading `c.res.status` / `c.res.headers.get(...)` after `await next()` in custom middlewares is already Zero-Context.) |
| `custom middleware reassigns c.res directly` | Use `c.header(...)` after `await next()` for header injection/removal rather than reassigning `c.res = new Response(...)` when body transformation isn't needed. |
| `W001: Control-flow or dynamic Hono registration detected` | Register routes with static string literal paths or `app.route()` / `app.basePath()` instead of runtime `for` loops. |
| `middleware factory or expression is not statically fusable` | Pass inline options or callbacks directly to official middlewares (`cors`, `csrf`, `bearerAuth`, `basicAuth`, `secureHeaders`, `jwt`, `jwk`, `requestId`, `cache`, `compress`, `etag`, `bodyLimit`, `timeout`, `timing`, `logger`, `jsxRenderer`) instead of opaque runtime-constructed middleware arrays. |
