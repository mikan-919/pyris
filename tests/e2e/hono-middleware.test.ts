import { describe, expect, test } from "bun:test";
import app from "./dist/hono-middleware.js";

describe("Pyris + Official Hono Built-in Middlewares", () => {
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
