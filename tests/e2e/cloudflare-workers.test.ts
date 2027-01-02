import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { Hono } from "hono";
import { cache } from "hono/cache";
import { except } from "hono/combine";
import { proxy } from "hono/proxy";
// @ts-ignore — generated at build time by `pyris build`
import worker from "../../examples/cloudflare-workers/dist/index.js";

function createMockEnv(upstreamOrigin = "") {
  const store = new Map<string, string>();
  const tracked: string[] = [];
  return {
    store,
    tracked,
    env: {
      APP_ENV: "production",
      UPSTREAM_ORIGIN: upstreamOrigin,
      KV: {
        async get(key: string) {
          return store.has(key) ? store.get(key)! : null;
        },
        async put(key: string, value: string) {
          store.set(key, value);
        },
      },
      ANALYTICS: {
        async track(event: string) {
          await Promise.resolve();
          tracked.push(event);
        },
      },
    },
  };
}

function createMockExecutionCtx() {
  const pending: Promise<unknown>[] = [];
  let passThroughCalled = 0;
  return {
    pending,
    get passThroughCalled() {
      return passThroughCalled;
    },
    ctx: {
      waitUntil(promise: Promise<unknown>) {
        pending.push(promise);
      },
      passThroughOnException() {
        passThroughCalled++;
      },
    },
  };
}

type StoredCacheEntry = {
  body: Uint8Array;
  status: number;
  statusText: string;
  headers: [string, string][];
};

function createWorkersCacheStorageMock() {
  const namespaces = new Map<string, Map<string, StoredCacheEntry>>();
  const normalizeKey = (req: RequestInfo | URL): string => {
    if (typeof req === "string") return new URL(req, "https://worker.example").href;
    if (req instanceof URL) return req.href;
    return req.url;
  };
  return {
    namespaces,
    caches: {
      async open(cacheName: string) {
        let ns = namespaces.get(cacheName);
        if (!ns) {
          ns = new Map();
          namespaces.set(cacheName, ns);
        }
        return {
          async match(req: RequestInfo | URL) {
            const hit = ns!.get(normalizeKey(req));
            if (!hit) return undefined;
            const h = new Headers();
            for (const [k, v] of hit.headers) h.append(k, v);
            return new Response(hit.body.slice(), {
              status: hit.status,
              statusText: hit.statusText,
              headers: h,
            });
          },
          async put(req: RequestInfo | URL, res: Response) {
            const clone = res.clone();
            const buf = new Uint8Array(await clone.arrayBuffer());
            const hdrs: [string, string][] = [];
            clone.headers.forEach((v, k) => hdrs.push([k, v]));
            ns!.set(normalizeKey(req), {
              body: buf,
              status: clone.status,
              statusText: clone.statusText,
              headers: hdrs,
            });
          },
          async delete(req: RequestInfo | URL) {
            return ns!.delete(normalizeKey(req));
          },
        };
      },
    },
  };
}

describe("Pyris Cloudflare Workers Compatibility & Zero-Context Bindings", () => {
  test("compiles to pure Web Standards Worker with zero __PyrisContext and zero Node/Bun globals", async () => {
    const compiled = await Bun.file(
      new URL("../../examples/cloudflare-workers/dist/index.js", import.meta.url),
    ).text();
    expect(compiled).not.toContain("class __PyrisContext");
    expect(compiled).not.toContain("__pyris_compose");
    expect(compiled).not.toContain("process.");
    expect(compiled).not.toContain("Buffer.");
    expect(compiled).not.toContain("require(");
    expect(compiled).toContain("env.KV.get(");
    expect(compiled).toContain("await env.KV.put(");
    expect(compiled).toContain("executionCtx.waitUntil(");
  });

  test("handles static route, c.env bindings, and dynamic params via worker.fetch(req, env, ctx)", async () => {
    const { env } = createMockEnv();
    const { ctx } = createMockExecutionCtx();

    const root = await worker.fetch(new Request("https://worker.example/"), env, ctx);
    expect(root.status).toBe(200);
    expect(await root.text()).toBe("Hello from Pyris on Cloudflare Workers!");

    const envRes = await worker.fetch(new Request("https://worker.example/env"), env, ctx);
    expect(envRes.status).toBe(200);
    expect(await envRes.json()).toEqual({ env: "production" });

    const userRes = await worker.fetch(new Request("https://worker.example/users/42"), env, ctx);
    expect(userRes.status).toBe(200);
    expect(await userRes.json()).toEqual({ id: "42" });
  });

  test("executes async KV put/get with early-return 404 and executionCtx.waitUntil() Zero-Context", async () => {
    const { env, tracked } = createMockEnv();
    const { ctx, pending } = createMockExecutionCtx();

    const miss = await worker.fetch(new Request("https://worker.example/kv/greeting"), env, ctx);
    expect(miss.status).toBe(404);
    expect(await miss.json()).toEqual({ error: "not_found" });

    const put = await worker.fetch(
      new Request("https://worker.example/kv/greeting", {
        method: "PUT",
        body: "hello-workerd",
      }),
      env,
      ctx,
    );
    expect(put.status).toBe(201);
    expect(await put.json()).toEqual({ ok: true, key: "greeting" });

    const hit = await worker.fetch(new Request("https://worker.example/kv/greeting"), env, ctx);
    expect(hit.status).toBe(200);
    expect(await hit.json()).toEqual({ key: "greeting", value: "hello-workerd" });

    const bg = await worker.fetch(
      new Request("https://worker.example/bg", {
        method: "POST",
        body: "page_view:/home",
      }),
      env,
      ctx,
    );
    expect(bg.status).toBe(202);
    expect(await bg.json()).toEqual({ accepted: true });
    expect(pending.length).toBe(1);
    await Promise.all(pending);
    expect(tracked).toEqual(["page_view:/home"]);
  });

  test("emulates Cloudflare Workers CacheStorage + proxy() + waitUntil() + missing ExecutionContext parity vs Hono v5", async () => {
    let upstreamHits = 0;
    const upstream = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        upstreamHits++;
        const url = new URL(req.url);
        return new Response(
          JSON.stringify({
            hit: upstreamHits,
            path: url.pathname,
            q: url.searchParams.get("q"),
            forwardedBy: req.headers.get("x-edge-proxy"),
            hasKeepAlive: req.headers.has("keep-alive"),
          }),
          {
            status: 200,
            headers: {
              "content-type": "application/json; charset=UTF-8",
              "x-upstream-seq": String(upstreamHits),
            },
          },
        );
      },
    });

    const prevCaches = (globalThis as Record<string, unknown>).caches;
    const tmpDir = mkdtempSync(join(tmpdir(), "pyris-cf-edge-"));
    const pyrisBin = resolve(import.meta.dir, "../../target/debug/pyris");

    try {
      const origin = `http://127.0.0.1:${upstream.port}`;
      const edgeSrc = `import { Hono } from "hono";
import { cache } from "hono/cache";
import { proxy } from "hono/proxy";

type Bindings = {
  UPSTREAM_ORIGIN: string;
  ANALYTICS: { track(ev: string): Promise<void> };
};

const app2 = new Hono<{ Bindings: Bindings }>();
app2.use(
  "/edge-cache/*",
  cache({
    cacheName: "edge-v1",
    cacheControl: "public, max-age=60",
    vary: ["Accept-Language"],
  }),
);
app2.get("/edge-cache/:slug", (c) => {
  const slug = c.req.param("slug");
  if (c.req.query("cookie") === "1") {
    c.header("Set-Cookie", "sid=abc; Path=/");
  }
  c.executionCtx.waitUntil(c.env.ANALYTICS.track("origin:" + slug));
  return c.json({
    slug,
    lang: c.req.header("accept-language") ?? "en",
  });
});
app2.get("/proxy-api/:item", (c) => {
  const item = c.req.param("item");
  const q = c.req.query("q") ?? "";
  c.executionCtx.waitUntil(c.env.ANALYTICS.track("proxy:" + item));
  return proxy(\`\${c.env.UPSTREAM_ORIGIN}/upstream/\${item}?q=\${q}\`, {
    ...c.req,
    headers: {
      ...c.req.header(),
      "x-edge-proxy": "pyris-worker",
    },
  });
});
app2.post("/multi-wait", async (c) => {
  const mode = c.req.query("mode") ?? "single";
  c.executionCtx.passThroughOnException();
  c.executionCtx.waitUntil(c.env.ANALYTICS.track("first:" + mode));
  if (mode === "double") {
    c.executionCtx.waitUntil(c.env.ANALYTICS.track("second:" + mode));
  }
  return c.json({ queued: mode === "double" ? 2 : 1 });
});
app2.onError((err, c) => c.json({ err: err.message }, 500));

export default app2;
`;
      const srcFile = join(tmpDir, "edge-worker.ts");
      const outFile = join(tmpDir, "edge-worker.js");
      writeFileSync(srcFile, edgeSrc);

      const buildRes = Bun.spawnSync(
        [pyrisBin, "build", srcFile, "--fail-on-fallback", "-o", outFile],
        { cwd: tmpDir, stdout: "pipe", stderr: "pipe" },
      );
      expect(buildRes.exitCode).toBe(0);

      const compiledJs = await Bun.file(outFile).text();
      expect(compiledJs).not.toContain("class __PyrisContext");
      expect(compiledJs).not.toContain("process.");
      expect(compiledJs).not.toContain("Buffer.");

      // Build live Hono v5 reference app with identical routes AFTER installing globalThis.caches
      const pyrisCacheMock = createWorkersCacheStorageMock();
      (globalThis as Record<string, unknown>).caches = pyrisCacheMock.caches;

      const pyrisWorker = (await import(`${pathToFileURL(outFile).href}?t=${Date.now()}`)).default;

      const createHonoRef = () => {
        const ref = new Hono<{
          Bindings: {
            UPSTREAM_ORIGIN: string;
            ANALYTICS: { track(ev: string): Promise<void> };
          };
        }>();
        ref.use(
          "/edge-cache/*",
          cache({
            cacheName: "edge-v1",
            cacheControl: "public, max-age=60",
            vary: ["Accept-Language"],
          }),
        );
        ref.get("/edge-cache/:slug", (c) => {
          const slug = c.req.param("slug");
          if (c.req.query("cookie") === "1") {
            c.header("Set-Cookie", "sid=abc; Path=/");
          }
          c.executionCtx.waitUntil(c.env.ANALYTICS.track("origin:" + slug));
          return c.json({
            slug,
            lang: c.req.header("accept-language") ?? "en",
          });
        });
        ref.get("/proxy-api/:item", (c) => {
          const item = c.req.param("item");
          const q = c.req.query("q") ?? "";
          c.executionCtx.waitUntil(c.env.ANALYTICS.track("proxy:" + item));
          return proxy(`${c.env.UPSTREAM_ORIGIN}/upstream/${item}?q=${q}`, {
            ...c.req,
            headers: {
              ...c.req.header(),
              "x-edge-proxy": "pyris-worker",
            },
          });
        });
        ref.post("/multi-wait", async (c) => {
          const mode = c.req.query("mode") ?? "single";
          c.executionCtx.passThroughOnException();
          c.executionCtx.waitUntil(c.env.ANALYTICS.track("first:" + mode));
          if (mode === "double") {
            c.executionCtx.waitUntil(c.env.ANALYTICS.track("second:" + mode));
          }
          return c.json({ queued: mode === "double" ? 2 : 1 });
        });
        ref.onError((err, c) => c.json({ err: err.message }, 500));
        return ref;
      };

      // 1. Cache miss -> background waitUntil(cache.put) -> cache hit -> Vary separation -> Authorization & Set-Cookie bypass
      const pEnv = createMockEnv(origin);
      const pCtx = createMockExecutionCtx();

      const missJa = await pyrisWorker.fetch(
        new Request("https://worker.example/edge-cache/shoes", {
          headers: { "Accept-Language": "ja" },
        }),
        pEnv.env,
        pCtx.ctx,
      );
      expect(missJa.status).toBe(200);
      expect(missJa.headers.get("cache-control")).toBe("public, max-age=60");
      expect(missJa.headers.get("vary")?.toLowerCase()).toBe("accept-language");
      expect(await missJa.json()).toEqual({ slug: "shoes", lang: "ja" });
      await Promise.all(pCtx.pending.splice(0));
      expect(pEnv.tracked).toEqual(["origin:shoes"]);

      // Second request with same Accept-Language=ja hits cache (handler does NOT re-run!)
      const hitJa = await pyrisWorker.fetch(
        new Request("https://worker.example/edge-cache/shoes", {
          headers: { "Accept-Language": "ja" },
        }),
        pEnv.env,
        pCtx.ctx,
      );
      expect(hitJa.status).toBe(200);
      expect(await hitJa.json()).toEqual({ slug: "shoes", lang: "ja" });
      await Promise.all(pCtx.pending.splice(0));
      expect(pEnv.tracked).toEqual(["origin:shoes"]);

      // Different Accept-Language=en is a separate Vary cache key -> misses and runs origin
      const missEn = await pyrisWorker.fetch(
        new Request("https://worker.example/edge-cache/shoes", {
          headers: { "Accept-Language": "en" },
        }),
        pEnv.env,
        pCtx.ctx,
      );
      expect(await missEn.json()).toEqual({ slug: "shoes", lang: "en" });
      await Promise.all(pCtx.pending.splice(0));
      expect(pEnv.tracked).toEqual(["origin:shoes", "origin:shoes"]);

      // Authorization header bypasses cache read & write
      await pyrisWorker.fetch(
        new Request("https://worker.example/edge-cache/shoes", {
          headers: { "Accept-Language": "ja", Authorization: "Bearer tok" },
        }),
        pEnv.env,
        pCtx.ctx,
      );
      await Promise.all(pCtx.pending.splice(0));
      expect(pEnv.tracked.length).toBe(3);

      // Response with Set-Cookie is NOT stored in cache
      const cookieRes1 = await pyrisWorker.fetch(
        new Request("https://worker.example/edge-cache/private?cookie=1"),
        pEnv.env,
        pCtx.ctx,
      );
      expect(cookieRes1.headers.get("set-cookie")).toContain("sid=abc");
      await Promise.all(pCtx.pending.splice(0));
      await pyrisWorker.fetch(
        new Request("https://worker.example/edge-cache/private?cookie=1"),
        pEnv.env,
        pCtx.ctx,
      );
      await Promise.all(pCtx.pending.splice(0));
      expect(pEnv.tracked.filter((t) => t === "origin:private").length).toBe(2);

      // 2. hono/proxy forwarding + hop-by-hop stripping + waitUntil parity vs Hono v5
      const honoCacheMock = createWorkersCacheStorageMock();
      (globalThis as Record<string, unknown>).caches = honoCacheMock.caches;
      const honoRef = createHonoRef();
      const hEnv = createMockEnv(origin);
      const hCtx = createMockExecutionCtx();

      (globalThis as Record<string, unknown>).caches = pyrisCacheMock.caches;
      const pProxy = await pyrisWorker.fetch(
        new Request("https://worker.example/proxy-api/widget?q=fast", {
          headers: { "keep-alive": "timeout=5" },
        }),
        pEnv.env,
        pCtx.ctx,
      );
      const hProxy = await honoRef.fetch(
        new Request("https://worker.example/proxy-api/widget?q=fast", {
          headers: { "keep-alive": "timeout=5" },
        }),
        hEnv.env,
        hCtx.ctx,
      );
      expect(pProxy.status).toBe(hProxy.status);
      const pProxyBody = await pProxy.json();
      const hProxyBody = await hProxy.json();
      expect(pProxyBody.path).toBe("/upstream/widget");
      expect(pProxyBody.q).toBe("fast");
      expect(pProxyBody.forwardedBy).toBe("pyris-worker");
      expect(pProxyBody.hasKeepAlive).toBe(hProxyBody.hasKeepAlive);
      expect(pProxyBody.hasKeepAlive).toBe(false);

      // 3. Multiple/conditional waitUntil + passThroughOnException
      const mwRes = await pyrisWorker.fetch(
        new Request("https://worker.example/multi-wait?mode=double", { method: "POST" }),
        pEnv.env,
        pCtx.ctx,
      );
      expect(await mwRes.json()).toEqual({ queued: 2 });
      expect(pCtx.passThroughCalled).toBe(1);
      await Promise.all(pCtx.pending.splice(0));
      expect(pEnv.tracked.slice(-2)).toEqual(["first:double", "second:double"]);

      // 4. Missing ExecutionContext throws exact Hono v5 error ("This context has no ExecutionContext")
      const pNoCtx = await pyrisWorker.fetch(
        new Request("https://worker.example/multi-wait", { method: "POST" }),
        pEnv.env,
      );
      const hNoCtx = await honoRef.fetch(
        new Request("https://worker.example/multi-wait", { method: "POST" }),
        hEnv.env,
      );
      expect(pNoCtx.status).toBe(500);
      expect(hNoCtx.status).toBe(500);
      expect(await pNoCtx.json()).toEqual(await hNoCtx.json());
    } finally {
      upstream.stop(true);
      if (prevCaches === undefined) {
        delete (globalThis as Record<string, unknown>).caches;
      } else {
        (globalThis as Record<string, unknown>).caches = prevCaches;
      }
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("cache({ keyGenerator, cacheName }) sync/async callbacks + except() match live Hono v5 with --fail-on-fallback", async () => {
    const tmpDir = mkdtempSync(new URL("./dist/cache-cb-", import.meta.url).pathname);
    const prevCaches = (globalThis as Record<string, unknown>).caches;
    const pyrisBin = resolve(import.meta.dir, "../../target/debug/pyris");
    try {
      const appSrc = `import { Hono } from "hono";
import { cache } from "hono/cache";
import { except } from "hono/combine";

type Env = {
  Bindings: {
    NS_PREFIX: string;
    RESOLVE_KEY: (id: string, tenant: string) => Promise<string>;
  };
  Variables: {
    tenant: string;
  };
};

let syncHits = 0;
let asyncHits = 0;
let exceptHits = 0;

const app = new Hono<Env>();

// 1. Sync keyGenerator + sync cacheName (ignores utm query param, partitions by x-region)
app.use(
  "/sync/*",
  cache({
    cacheName: (c) => "sync-" + (c.req.header("x-region") ?? "us"),
    keyGenerator: (c) => c.req.path + "?v=" + (c.req.query("v") ?? "0"),
    cacheControl: "public, max-age=120",
    vary: ["Accept-Language"],
    wait: true,
  }),
);
app.get("/sync/:slug", (c) => {
  syncHits++;
  return c.json({
    slug: c.req.param("slug"),
    v: c.req.query("v") ?? "0",
    lang: c.req.header("accept-language") ?? "en",
    hits: syncHits,
  });
});

// 2. Async keyGenerator + async cacheName using outer c.set() + route c.req.param() + c.env
app.use("/async/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "default");
  await next();
});
app.use(
  "/async/:id",
  cache({
    cacheName: async (c) => \`\${c.env.NS_PREFIX}:\${c.get("tenant")}\`,
    keyGenerator: async (c) => await c.env.RESOLVE_KEY(c.req.param("id"), c.get("tenant")),
    wait: true,
    cacheableStatusCodes: [200, 201],
  }),
);
app.get("/async/:id", (c) => {
  asyncHits++;
  return c.json({ id: c.req.param("id"), tenant: c.get("tenant"), hits: asyncHits }, 201);
});

// 3. hono/combine except() + dynamic cacheName & keyGenerator
app.use(
  "/cond/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    cache({
      cacheName: (c) => "cond-" + (c.req.header("x-region") ?? "us"),
      keyGenerator: (c) => "k:" + c.req.path,
      wait: true,
    }),
  ),
);
app.get("/cond/item", (c) => {
  exceptHits++;
  return c.json({ hits: exceptHits });
});

export default app;
`;
      const srcFile = join(tmpDir, "cache-cb.ts");
      const outFile = join(tmpDir, "cache-cb.js");
      writeFileSync(srcFile, appSrc);

      const buildRes = Bun.spawnSync(
        [pyrisBin, "build", srcFile, "--fail-on-fallback", "-o", outFile],
        { cwd: tmpDir, stdout: "pipe", stderr: "pipe" },
      );
      if (buildRes.exitCode !== 0) {
        throw new Error(
          `pyris build failed (${buildRes.exitCode}): ${buildRes.stderr.toString()}`,
        );
      }

      const compiledJs = await Bun.file(outFile).text();
      expect(compiledJs).toContain("__pyris_cache_w(");

      // Also verify single-scope dynamic cache() + except() prunes hono/cache, hono/combine, and __PyrisContext completely
      const singleSrc = `import { Hono } from "hono";
import { cache } from "hono/cache";
import { except } from "hono/combine";
const app = new Hono();
app.use(
  "/p/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    cache({
      cacheName: (c) => "p-" + (c.req.header("x-region") ?? "us"),
      keyGenerator: (c) => c.req.path + "?v=" + (c.req.query("v") ?? "0"),
      wait: true,
    }),
  ),
);
app.get("/p/item", (c) => c.json({ ok: true }));
export default app;
`;
      const singleSrcFile = join(tmpDir, "single-cache-cb.ts");
      const singleOutFile = join(tmpDir, "single-cache-cb.js");
      writeFileSync(singleSrcFile, singleSrc);
      const singleBuild = Bun.spawnSync(
        [pyrisBin, "build", singleSrcFile, "--fail-on-fallback", "-o", singleOutFile],
        { cwd: tmpDir, stdout: "pipe", stderr: "pipe" },
      );
      expect(singleBuild.exitCode).toBe(0);
      const singleJs = await Bun.file(singleOutFile).text();
      expect(singleJs).not.toContain('"hono/cache"');
      expect(singleJs).not.toContain('"hono/combine"');
      expect(singleJs).not.toContain("class __PyrisContext");

      const pyrisWorker = (await import(`${pathToFileURL(outFile).href}?t=${Date.now()}`)).default;

      // Build identical live Hono v5 reference app
      const makeHonoRef = () => {
        let syncHits = 0;
        let asyncHits = 0;
        let exceptHits = 0;
        const h = new Hono<{
          Bindings: {
            NS_PREFIX: string;
            RESOLVE_KEY: (id: string, tenant: string) => Promise<string>;
          };
          Variables: { tenant: string };
        }>();
        h.use(
          "/sync/*",
          cache({
            cacheName: (c) => "sync-" + (c.req.header("x-region") ?? "us"),
            keyGenerator: (c) => c.req.path + "?v=" + (c.req.query("v") ?? "0"),
            cacheControl: "public, max-age=120",
            vary: ["Accept-Language"],
            wait: true,
          }),
        );
        h.get("/sync/:slug", (c) => {
          syncHits++;
          return c.json({
            slug: c.req.param("slug"),
            v: c.req.query("v") ?? "0",
            lang: c.req.header("accept-language") ?? "en",
            hits: syncHits,
          });
        });
        h.use("/async/*", async (c, next) => {
          c.set("tenant", c.req.header("x-tenant") ?? "default");
          await next();
        });
        h.use(
          "/async/:id",
          cache({
            cacheName: async (c) => `${c.env.NS_PREFIX}:${c.get("tenant")}`,
            keyGenerator: async (c) => await c.env.RESOLVE_KEY(c.req.param("id"), c.get("tenant")),
            wait: true,
            cacheableStatusCodes: [200, 201],
          }),
        );
        h.get("/async/:id", (c) => {
          asyncHits++;
          return c.json({ id: c.req.param("id"), tenant: c.get("tenant"), hits: asyncHits }, 201);
        });
        h.use(
          "/cond/*",
          except(
            (c) => c.req.header("x-bypass") === "1",
            cache({
              cacheName: (c) => "cond-" + (c.req.header("x-region") ?? "us"),
              keyGenerator: (c) => "k:" + c.req.path,
              wait: true,
            }),
          ),
        );
        h.get("/cond/item", (c) => {
          exceptHits++;
          return c.json({ hits: exceptHits });
        });
        return h;
      };

      const pyrisCacheMock = createWorkersCacheStorageMock();
      const honoCacheMock = createWorkersCacheStorageMock();
      (globalThis as Record<string, unknown>).caches = honoCacheMock.caches;
      const honoRef = makeHonoRef();
      const mkEnv = () => ({
        NS_PREFIX: "ns",
        RESOLVE_KEY: async (id: string, tenant: string) => {
          await Promise.resolve();
          return `https://worker.example/resolved/${tenant}/${id}`;
        },
      });
      const pEnv = mkEnv();
      const hEnv = mkEnv();

      const callBoth = async (url: string, init?: RequestInit) => {
        (globalThis as Record<string, unknown>).caches = pyrisCacheMock.caches;
        const pRes = await pyrisWorker.fetch(new Request(url, init), pEnv, createMockExecutionCtx().ctx);
        (globalThis as Record<string, unknown>).caches = honoCacheMock.caches;
        const hRes = await honoRef.fetch(new Request(url, init), hEnv, createMockExecutionCtx().ctx);
        expect(pRes.status).toBe(hRes.status);
        expect(pRes.headers.get("cache-control")).toBe(hRes.headers.get("cache-control"));
        expect(pRes.headers.get("vary")).toBe(hRes.headers.get("vary"));
        const pBody = await pRes.json();
        const hBody = await hRes.json();
        expect(pBody).toEqual(hBody);
        return pBody;
      };

      // Sync keyGenerator: utm ignored -> 2nd request hits cache (hits stays 1)
      const s1 = await callBoth("https://worker.example/sync/alpha?v=1&utm=a", {
        headers: { "x-region": "jp", "accept-language": "ja" },
      });
      expect(s1).toEqual({ slug: "alpha", v: "1", lang: "ja", hits: 1 });
      const s2 = await callBoth("https://worker.example/sync/alpha?v=1&utm=b", {
        headers: { "x-region": "jp", "accept-language": "ja" },
      });
      expect(s2).toEqual({ slug: "alpha", v: "1", lang: "ja", hits: 1 });

      // Different x-region -> different cacheName namespace -> cache miss (hits becomes 2)
      const s3 = await callBoth("https://worker.example/sync/alpha?v=1&utm=b", {
        headers: { "x-region": "eu", "accept-language": "ja" },
      });
      expect(s3).toEqual({ slug: "alpha", v: "1", lang: "ja", hits: 2 });

      // Different Accept-Language (vary) -> cache miss (hits becomes 3)
      const s4 = await callBoth("https://worker.example/sync/alpha?v=1", {
        headers: { "x-region": "jp", "accept-language": "en" },
      });
      expect(s4).toEqual({ slug: "alpha", v: "1", lang: "en", hits: 3 });

      // Authorization header bypasses cache (hits becomes 4)
      const sAuth = await callBoth("https://worker.example/sync/alpha?v=1", {
        headers: { "x-region": "jp", "accept-language": "ja", authorization: "Bearer tok" },
      });
      expect(sAuth).toEqual({ slug: "alpha", v: "1", lang: "ja", hits: 4 });

      // Async keyGenerator + async cacheName + outer c.set + route param + status 201
      const a1 = await callBoth("https://worker.example/async/42?ignored=1", {
        headers: { "x-tenant": "acme" },
      });
      expect(a1).toEqual({ id: "42", tenant: "acme", hits: 1 });
      const a2 = await callBoth("https://worker.example/async/42?ignored=2", {
        headers: { "x-tenant": "acme" },
      });
      expect(a2).toEqual({ id: "42", tenant: "acme", hits: 1 });
      const a3 = await callBoth("https://worker.example/async/42", {
        headers: { "x-tenant": "beta" },
      });
      expect(a3).toEqual({ id: "42", tenant: "beta", hits: 2 });

      // except() bypass vs cached
      const c1 = await callBoth("https://worker.example/cond/item?a=1");
      expect(c1).toEqual({ hits: 1 });
      const c2 = await callBoth("https://worker.example/cond/item?a=2");
      expect(c2).toEqual({ hits: 1 });
      const cBypass = await callBoth("https://worker.example/cond/item?a=2", {
        headers: { "x-bypass": "1" },
      });
      expect(cBypass).toEqual({ hits: 2 });

      // Verify identical cache namespaces opened between Pyris and Hono v5
      expect([...pyrisCacheMock.namespaces.keys()].sort()).toEqual(
        [...honoCacheMock.namespaces.keys()].sort(),
      );
      for (const ns of pyrisCacheMock.namespaces.keys()) {
        expect([...pyrisCacheMock.namespaces.get(ns)!.keys()].sort()).toEqual(
          [...honoCacheMock.namespaces.get(ns)!.keys()].sort(),
        );
      }
    } finally {
      if (prevCaches === undefined) {
        delete (globalThis as Record<string, unknown>).caches;
      } else {
        (globalThis as Record<string, unknown>).caches = prevCaches;
      }
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("cache({ onCacheNotAvailable }) callbacks & const cacheControl/vary match live Hono v5 with --fail-on-fallback", async () => {
    const tmpDir = mkdtempSync(join(import.meta.dir, ".tmp-cache-not-avail-"));
    const srcPath = join(tmpDir, "app.ts");
    const outPath = join(tmpDir, "app.out.js");
    const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    const prevCaches = (globalThis as Record<string, unknown>).caches;
    const prevLog = (globalThis as Record<string, unknown>).__PYRIS_TEST_CACHE_LOGS;
    try {
      writeFileSync(
        srcPath,
        `import { Hono } from "hono";
import { cache } from "hono/cache";
import { except } from "hono/combine";

const CACHE_CTRL = "public, max-age=120";
const VARY_ARR = ["Accept-Language", "X-Region"] as const;
const VARY_STR = "Accept-Encoding";

function pushLog(tag: string, reason: string) {
  const arr = (globalThis as any).__PYRIS_TEST_CACHE_LOGS;
  if (arr) arr.push(tag + ":" + reason);
}
function recordNamed(reason: string) {
  pushLog("named", reason);
}
const reporter = {
  warn(reason: string) {
    pushLog("member", reason);
  },
};

const app = new Hono();
let hits = 0;

app.use(
  "/arrow/*",
  cache({
    cacheName: "c-arrow",
    wait: true,
    cacheControl: CACHE_CTRL,
    vary: VARY_ARR as unknown as string[],
    onCacheNotAvailable: (reason) => pushLog("arrow", reason),
  }),
);
app.get("/arrow/item", (c) => c.json({ ok: "arrow", hits: ++hits }));

app.use(
  "/named/*",
  cache({
    cacheName: "c-named",
    wait: true,
    vary: VARY_STR,
    onCacheNotAvailable: recordNamed,
  }),
);
app.get("/named/item", (c) => c.json({ ok: "named", hits: ++hits }));

app.use(
  "/method/*",
  cache({
    cacheName: "c-method",
    wait: true,
    onCacheNotAvailable(reason) {
      pushLog("method", reason);
    },
  }),
);
app.get("/method/item", (c) => c.json({ ok: "method", hits: ++hits }));

app.use(
  "/member/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    cache({
      cacheName: "c-member",
      wait: true,
      onCacheNotAvailable: reporter.warn,
    }),
  ),
);
app.get("/member/item", (c) => c.json({ ok: "member", hits: ++hits }));

export default app;
`,
      );

      const buildRes = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "-o", outPath, "--fail-on-fallback"],
        { stdout: "pipe", stderr: "pipe" },
      );
      if (buildRes.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${buildRes.stdout.toString()}\n${buildRes.stderr.toString()}`,
        );
      }

      const code = await Bun.file(outPath).text();
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain('"hono/cache"');
      expect(code).not.toContain('"hono/combine"');

      // Phase 1: caches is undefined -> callbacks fire once at module init in exact registration order
      delete (globalThis as Record<string, unknown>).caches;
      const pyrisLogs: string[] = [];
      (globalThis as Record<string, unknown>).__PYRIS_TEST_CACHE_LOGS = pyrisLogs;
      const { default: pyrisNoCache } = await import(`${outPath}?nocache=${Date.now()}`);

      const honoLogs: string[] = [];
      (globalThis as Record<string, unknown>).__PYRIS_TEST_CACHE_LOGS = honoLogs;
      const { default: honoNoCache } = await import(`${srcPath}?nocache=${Date.now()}`);

      expect(pyrisLogs).toEqual(honoLogs);
      expect(pyrisLogs).toEqual([
        "arrow:Cache Middleware is not enabled because caches is not defined.",
        "named:Cache Middleware is not enabled because caches is not defined.",
        "method:Cache Middleware is not enabled because caches is not defined.",
        "member:Cache Middleware is not enabled because caches is not defined.",
      ]);

      // Requests still pass through cleanly without caches
      const pNo1 = await pyrisNoCache.fetch(new Request("https://worker.example/arrow/item"));
      const hNo1 = await honoNoCache.fetch(new Request("https://worker.example/arrow/item"));
      expect(pNo1.status).toBe(hNo1.status);
      expect(await pNo1.json()).toEqual(await hNo1.json());

      // Phase 2: caches IS defined -> no onCacheNotAvailable callbacks fire, const cacheControl/vary work identically
      const pyrisCacheMock = createWorkersCacheStorageMock();
      const honoCacheMock = createWorkersCacheStorageMock();

      const pyrisLogs2: string[] = [];
      (globalThis as Record<string, unknown>).__PYRIS_TEST_CACHE_LOGS = pyrisLogs2;
      (globalThis as Record<string, unknown>).caches = pyrisCacheMock.caches;
      const { default: pyrisWithCache } = await import(`${outPath}?withcache=${Date.now()}`);

      const honoLogs2: string[] = [];
      (globalThis as Record<string, unknown>).__PYRIS_TEST_CACHE_LOGS = honoLogs2;
      (globalThis as Record<string, unknown>).caches = honoCacheMock.caches;
      const { default: honoWithCache } = await import(`${srcPath}?withcache=${Date.now()}`);

      expect(pyrisLogs2).toEqual([]);
      expect(honoLogs2).toEqual([]);

      const callBoth = async (url: string, init?: RequestInit) => {
        (globalThis as Record<string, unknown>).caches = pyrisCacheMock.caches;
        const pRes = await pyrisWithCache.fetch(new Request(url, init));
        const pBody = await pRes.json();
        (globalThis as Record<string, unknown>).caches = honoCacheMock.caches;
        const hRes = await honoWithCache.fetch(new Request(url, init));
        const hBody = await hRes.json();
        expect(pRes.status).toBe(hRes.status);
        expect(pRes.headers.get("cache-control")).toBe(hRes.headers.get("cache-control"));
        expect(pBody).toEqual(hBody);
        return pBody;
      };

      const r1 = await callBoth("https://worker.example/arrow/item", {
        headers: { "Accept-Language": "ja", "X-Region": "jp" },
      });
      const r2 = await callBoth("https://worker.example/arrow/item", {
        headers: { "Accept-Language": "ja", "X-Region": "jp" },
      });
      expect(r2).toEqual(r1);
      const r3 = await callBoth("https://worker.example/arrow/item", {
        headers: { "Accept-Language": "en", "X-Region": "us" },
      });
      expect(r3.hits).toBe(2);

      const m1 = await callBoth("https://worker.example/member/item");
      const m2 = await callBoth("https://worker.example/member/item");
      expect(m2).toEqual(m1);
      const mBypass = await callBoth("https://worker.example/member/item", {
        headers: { "x-bypass": "1" },
      });
      expect(mBypass.hits).toBe(m1.hits + 1);
    } finally {
      if (prevCaches === undefined) {
        delete (globalThis as Record<string, unknown>).caches;
      } else {
        (globalThis as Record<string, unknown>).caches = prevCaches;
      }
      if (prevLog === undefined) {
        delete (globalThis as Record<string, unknown>).__PYRIS_TEST_CACHE_LOGS;
      } else {
        (globalThis as Record<string, unknown>).__PYRIS_TEST_CACHE_LOGS = prevLog;
      }
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
