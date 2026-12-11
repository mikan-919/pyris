import { describe, expect, test } from "bun:test";
// @ts-ignore — generated at build time by `pyris build`
import worker from "../../examples/cloudflare-workers/dist/index.js";

function createMockEnv() {
  const store = new Map<string, string>();
  const tracked: string[] = [];
  return {
    store,
    tracked,
    env: {
      APP_ENV: "production",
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
  return {
    pending,
    ctx: {
      waitUntil(promise: Promise<unknown>) {
        pending.push(promise);
      },
      passThroughOnException() {},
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
});
