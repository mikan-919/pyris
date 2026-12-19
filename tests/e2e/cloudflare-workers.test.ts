import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { Hono } from "hono";
import { cache } from "hono/cache";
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
});
