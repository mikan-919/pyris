import { describe, expect, test } from "bun:test";
import app from "./dist/hybrid.js";

describe("Pyris Phase 3: hybrid fallback & extended Hono compatibility", () => {
  test("static route works alongside dynamic fallback routes", async () => {
    const res = await app.request("/static");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("from-static");
    expect(res.headers.get("x-hybrid")).toBe("yes");
  });

  test("for-loop dynamic routes execute via fallback with global middleware", async () => {
    const a = await app.request("/dyn/alpha");
    expect(a.status).toBe(200);
    expect(await a.text()).toBe("dyn:alpha");
    expect(a.headers.get("x-hybrid")).toBe("yes");

    const b = await app.request("/dyn/beta");
    expect(b.status).toBe(200);
    expect(await b.text()).toBe("dyn:beta");
  });

  test("dynamic path expression with :param works in fallback", async () => {
    const res = await app.request("/dyn-param/777");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("dyn-id:777");
    expect(res.headers.get("x-hybrid")).toBe("yes");
  });

  test("app.all() matches multiple HTTP methods", async () => {
    const g = await app.request("/any", { method: "GET" });
    expect(await g.text()).toBe("method:GET");

    const p = await app.request("/any", { method: "PUT" });
    expect(await p.text()).toBe("method:PUT");
  });

  test("app.on(methods[], paths[]) registers full cartesian product", async () => {
    const r1 = await app.request("/m1", { method: "GET" });
    expect(await r1.text()).toBe("GET:/m1");

    const r2 = await app.request("/m2", { method: "POST" });
    expect(await r2.text()).toBe("POST:/m2");
  });

  test("multi-handler route chain executes in order", async () => {
    const res = await app.request("/chain");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("ok+2");
  });

  test("async handler rejection is caught by app.onError", async () => {
    const res = await app.request("/async-boom");
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ caught: "async-failure" });
  });

  test("c.notFound() delegates to custom notFound handler", async () => {
    const res = await app.request("/explicit-404");
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("custom-404");
  });
});
