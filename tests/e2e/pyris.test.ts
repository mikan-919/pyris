import { describe, expect, test } from "bun:test";
import app from "./dist/fixture.js";

describe("Pyris AOT compiled Hono compatibility (Phase 1)", () => {
  test("GET / static route + global onion middleware header", async () => {
    const res = await app.request("/");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("Hello Pyris!");
    expect(res.headers.get("x-powered-by")).toBe("Pyris");
  });

  test("HEAD / falls back to GET with empty body", async () => {
    const res = await app.request("/", { method: "HEAD" });
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("");
    expect(res.headers.get("x-powered-by")).toBe("Pyris");
  });

  test("POST /echo reads JSON body, c.status(201), and c.get() from middleware", async () => {
    const res = await app.request("/echo", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "pyris" }),
    });
    expect(res.status).toBe(201);
    expect(await res.json()).toEqual({ received: "pyris", trace: "t-123" });
    expect(res.headers.get("x-powered-by")).toBe("Pyris");
  });

  test("GET /search reads query params", async () => {
    const res = await app.request("/search?q=hono&tag=rust");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ q: "hono", tag: "rust" });
  });

  test("regex-constrained param :id{[0-9]+}", async () => {
    const ok = await app.request("/posts/42");
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ postId: 42 });

    const miss = await app.request("/posts/abc");
    expect(miss.status).toBe(404);
    expect(await miss.json()).toEqual({ error: "not_found", path: "/posts/abc" });
  });

  test("optional param :type?", async () => {
    const r1 = await app.request("/animals");
    expect(r1.status).toBe(200);
    expect(await r1.json()).toEqual({ type: "all" });

    const r2 = await app.request("/animals/cat");
    expect(r2.status).toBe(200);
    expect(await r2.json()).toEqual({ type: "cat" });
  });

  test("wildcard route /files/*", async () => {
    const res = await app.request("/files/a/b/c.txt");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("file:/files/a/b/c.txt");
  });

  test("scoped middleware /admin/* short-circuits and allows authorized requests", async () => {
    const denied = await app.request("/admin/dashboard");
    expect(denied.status).toBe(403);
    expect(await denied.text()).toBe("Forbidden");
    expect(denied.headers.get("x-powered-by")).toBe("Pyris");

    const allowed = await app.request("/admin/dashboard", {
      headers: { "x-admin": "secret" },
    });
    expect(allowed.status).toBe(200);
    expect(await allowed.text()).toBe("secret-dashboard");
  });

  test("basePath + route sub-app composition", async () => {
    const list = await app.request("/api/items");
    expect(list.status).toBe(200);
    expect(await list.json()).toEqual({ list: ["a", "b"] });

    const one = await app.request("/api/items/99");
    expect(one.status).toBe(200);
    expect(await one.json()).toEqual({ subId: "99" });
  });

  test("redirect", async () => {
    const res = await app.request("/old");
    expect(res.status).toBe(301);
    expect(res.headers.get("location")).toBe("/new");
  });

  test("custom onError catches thrown errors", async () => {
    const res = await app.request("/boom");
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: "kaboom" });
  });

  test("custom notFound runs with global middleware", async () => {
    const res = await app.request("/does-not-exist");
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found", path: "/does-not-exist" });
    expect(res.headers.get("x-powered-by")).toBe("Pyris");
  });

  test("all E2E test suites target the freshly built debug pyris binary (never stale/missing release binary)", async () => {
    const { readdirSync, readFileSync } = await import("node:fs");
    const { join } = await import("node:path");
    const dir = import.meta.dir;
    const forbidden = "target/" + "release/pyris";
    const offenders: string[] = [];
    for (const name of readdirSync(dir)) {
      if (!name.endsWith(".test.ts")) continue;
      const src = readFileSync(join(dir, name), "utf8");
      if (src.includes(forbidden)) offenders.push(name);
    }
    expect(offenders).toEqual([]);
  });
});
