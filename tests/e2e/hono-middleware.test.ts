import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import app from "./dist/hono-middleware.js";

describe("Pyris + Official Hono Built-in Middlewares", () => {
  test("official poweredBy() and secureHeaders() fuse at compile time into __HDR_0", async () => {
    const res = await app.request("/fused");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ fused: true });
    expect(res.headers.get("x-powered-by")).toBe("Pyris");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("x-frame-options")).toBe("SAMEORIGIN");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");

    const head = await app.request("/fused", { method: "HEAD" });
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
    expect(head.headers.get("x-powered-by")).toBe("Pyris");

    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).toContain("const __HDR_0 =");
    expect(compiled).toContain('case "/fused": return __isHead ? new Response(null, __HDR_0) : new Response("{\\"fused\\":true}", __HDR_0);');
  });

  test("hono/powered-by and hono/secure-headers work seamlessly", async () => {
    const res = await app.request("/api/ping", {
      headers: { origin: "https://example.com" },
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ pong: true });
    expect(res.headers.get("x-powered-by")).toBe("Pyris");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("access-control-allow-origin")).toBe("https://example.com");
  });

  test("hono/cors handles OPTIONS preflight request", async () => {
    const res = await app.request("/api/ping", {
      method: "OPTIONS",
      headers: {
        origin: "https://example.com",
        "access-control-request-method": "POST",
      },
    });
    expect(res.status).toBe(204);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://example.com");
    expect(res.headers.get("access-control-allow-methods")).toContain("POST");
  });

  test("hono/etag generates ETag and returns 304 on If-None-Match", async () => {
    const first = await app.request("/etag/hello");
    expect(first.status).toBe(200);
    expect(await first.text()).toBe("etag-body");
    const tag = first.headers.get("etag");
    expect(tag).toBeTruthy();

    const second = await app.request("/etag/hello", {
      headers: { "if-none-match": tag! },
    });
    expect(second.status).toBe(304);
  });

  test("hono/bearer-auth rejects unauthorized and allows valid token", async () => {
    const denied = await app.request("/secure/data");
    expect(denied.status).toBe(401);

    const allowed = await app.request("/secure/data", {
      headers: { authorization: "Bearer top-secret" },
    });
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toEqual({ ok: true });
  });
});
