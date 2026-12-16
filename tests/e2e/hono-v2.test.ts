import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sign } from "hono/jwt";
// @ts-ignore — generated at build time by `pyris build --sourcemap`
import app, { logs } from "./dist/hono-v2.js";

describe("Pyris v0.2: official middlewares, routePath, sourcemaps & AOT JSON pre-serialization", () => {
  test("hono/logger records request log lines", async () => {
    const before = logs.length;
    const res = await app.request("/logged/ping");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("pong");
    expect(logs.length).toBeGreaterThan(before);
    expect(logs.some((l: string) => l.includes("/logged/ping"))).toBe(true);
  });

  test("hono/timing sets Server-Timing header", async () => {
    const res = await app.request("/timed/work");
    expect(res.status).toBe(200);
    expect(res.headers.get("server-timing")).toContain("db;");
  });

  test("hono/timeout allows fast route and aborts slow route with 504", async () => {
    const fast = await app.request("/slow/fast");
    expect(fast.status).toBe(200);
    expect(await fast.text()).toBe("quick");

    const slow = await app.request("/slow/hang");
    expect(slow.status).toBe(504);
  });

  test("hono/jwt fuses Zero-Context, prunes import, and validates HS256/401/exp parity", async () => {
    const js = readFileSync(join(import.meta.dir, "dist", "hono-v2.js"), "utf8");
    expect(js).not.toContain("hono/jwt");
    expect(js).not.toContain("__PyrisContext");
    expect(js).toContain("async function __pyris_jwt_verify(");

    const unauth = await app.request("/jwt/me");
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("www-authenticate")).toContain('error="invalid_request"');

    const badScheme = await app.request("/jwt/me", {
      headers: { Authorization: "Basic abc" },
    });
    expect(badScheme.status).toBe(401);
    expect(badScheme.headers.get("www-authenticate")).toContain("invalid credentials structure");

    const badSig = await app.request("/jwt/me", {
      headers: { Authorization: "Bearer a.b.c" },
    });
    expect(badSig.status).toBe(401);
    expect(badSig.headers.get("www-authenticate")).toContain('error="invalid_token"');

    const expired = await sign({ sub: "old", exp: 1 }, "pyris-super-secret", "HS256");
    const expRes = await app.request("/jwt/me", {
      headers: { Authorization: `Bearer ${expired}` },
    });
    expect(expRes.status).toBe(401);

    const token = await sign({ sub: "user-777" }, "pyris-super-secret", "HS256");
    const ok = await app.request("/jwt/me", {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ sub: "user-777" });
  });

  test("c.req.routePath and c.req.matchedRoutes work on static and dynamic routes", async () => {
    const s = await app.request("/meta/static");
    expect(await s.json()).toEqual({ routePath: "/meta/static", matchedCount: 1 });

    const d = await app.request("/meta/orgs/pyris/repos/compiler");
    expect(await d.json()).toEqual({
      routePath: "/meta/orgs/:org/repos/:repo",
      org: "pyris",
      repo: "compiler",
    });
  });

  test("constant c.json() literal is pre-serialized at compile time and emits valid v3 sourcemap", async () => {
    const res = await app.request("/const-json");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, items: [1, 2, 3] });

    const jsPath = join(import.meta.dir, "dist", "hono-v2.js");
    const mapPath = join(import.meta.dir, "dist", "hono-v2.js.map");
    const js = readFileSync(jsPath, "utf8");
    const map = JSON.parse(readFileSync(mapPath, "utf8"));

    expect(js).toContain('new Response("{\\"ok\\":true,\\"items\\":[1,2,3]}", __JSON_200)');
    expect(js).toContain("//# sourceMappingURL=hono-v2.js.map");
    expect(map.version).toBe(3);
    expect(map.sources).toEqual(["hono-v2.ts"]);
    expect(typeof map.mappings).toBe("string");
    expect(map.mappings.length).toBeGreaterThan(0);
  });

  test("AOT middleware-to-response fusion merges static headers at compile time", async () => {
    const res = await app.request("/fused/info");
    expect(res.status).toBe(200);
    expect(res.headers.get("x-fused")).toBe("pyris");
    expect(await res.json()).toEqual({ fused: true });

    const js = readFileSync(join(import.meta.dir, "dist", "hono-v2.js"), "utf8");
    expect(js).toContain("const __HDR_");
    expect(js).toContain('"x-fused": "pyris"');
  });

  test("app.mount() delegates stripped pathname and query to external Fetch handler", async () => {
    const rootRes = await app.request("/legacy");
    expect(rootRes.status).toBe(200);
    expect(await rootRes.text()).toBe("legacy:GET:/");

    const subRes = await app.request("/legacy/v1/items?limit=10", { method: "POST" });
    expect(subRes.status).toBe(200);
    expect(await subRes.text()).toBe("legacy:POST:/v1/items?limit=10");
  });

  test("hono/compress fuses Zero-Context, prunes import, and matches Hono v5 gzip/deflate/HEAD/Vary parity", async () => {
    const js = readFileSync(join(import.meta.dir, "dist", "hono-v2.js"), "utf8");
    expect(js).not.toContain("hono/compress");
    expect(js).toContain("function __pyris_compress(");

    const res = await app.request("/compressed/big", {
      headers: { "Accept-Encoding": "gzip" },
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-encoding")).toBe("gzip");
    expect(res.headers.get("vary")).toBe("Accept-Encoding");
    expect(res.headers.get("content-length")).toBeNull();
    const gunzipped = await new Response(res.body!.pipeThrough(new DecompressionStream("gzip"))).json();
    expect(gunzipped).toEqual({ payload: "hello-pyris-".repeat(200) });

    const defRes = await app.request("/compressed/big", {
      headers: { "Accept-Encoding": "deflate" },
    });
    expect(defRes.status).toBe(200);
    expect(defRes.headers.get("content-encoding")).toBe("deflate");
    expect(defRes.headers.get("vary")).toBe("Accept-Encoding");

    const qRes = await app.request("/compressed/big", {
      headers: { "Accept-Encoding": "deflate;q=0.4, gzip;q=0.9" },
    });
    expect(qRes.headers.get("content-encoding")).toBe("gzip");

    const noAe = await app.request("/compressed/big");
    expect(noAe.status).toBe(200);
    expect(noAe.headers.get("content-encoding")).toBeNull();
    expect(noAe.headers.get("vary")).toBe("Accept-Encoding");

    const headRes = await app.request("/compressed/big", {
      method: "HEAD",
      headers: { "Accept-Encoding": "gzip" },
    });
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get("content-encoding")).toBe("gzip");
    expect(await headRes.text()).toBe("");
  });
});
