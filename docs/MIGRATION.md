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
  Output size         : 3.36 KB (3442 bytes)
```

## 3. Integrate with Your Dev & Build Tooling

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

## 4. Guarding Against Regressions in CI

Add `--fail-on-fallback` to your CI build script so any PR that accidentally introduces a runtime Context fallback fails immediately with a per-route explanation:

```bash
npx pyris build src/index.ts -o dist/index.js --minify --fail-on-fallback
```

Combine with `--json` for machine-readable reporting in CI dashboards:

```bash
npx pyris build src/index.ts --json --stats --fail-on-fallback
```

## 5. Common Patterns for 100% Zero-Context

Pyris preserves 100% Hono v5 semantics even when a route falls back to `__PyrisContext`, so your app always works out of the box. If `--explain` flags a fallback on a hot path, these adjustments typically unlock Zero-Context immediately:

| Fallback Reason | Recommended Adjustment |
|---|---|
| `handler reads or mutates c.res directly` | Return a `Response` directly or use `c.header(...)` / `c.status(...)` + `c.json(...)` / `c.text(...)`. |
| `custom middleware uses dynamic Context or post-next() logic` | Keep custom middlewares to `const` bindings, guards (`if (...) return ...` / `throw new HTTPException(...)`), `c.set()` / `c.get()` / `c.var`, and static `c.header()` before or after `await next()`. |
| `W001: Control-flow or dynamic Hono registration detected` | Register routes with static string literal paths or `app.route()` / `app.basePath()` instead of runtime `for` loops. |
| `middleware factory or expression is not statically fusable` | Pass static literal options to official middlewares (`cors`, `secureHeaders`, `bearerAuth`, `basicAuth`, `jwt`, `csrf`, `requestId`, `cache`, `compress`, `etag`, `bodyLimit`, `timeout`, `timing`, `logger`, `jsxRenderer`). |
