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
    expect(compiled).toMatch(
      /case "\/fused": return __isHead \? new Response\(null, __HDR_\d+\) : new Response\("\{\\"fused\\":true\}", __HDR_\d+\);/,
    );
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
    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).not.toContain("import ");
    expect(compiled).not.toContain("__PyrisContext");

    const first = await app.request("/etag/hello");
    expect(first.status).toBe(200);
    expect(await first.text()).toBe("etag-body");
    const tag = first.headers.get("etag");
    expect(tag).toBeTruthy();
    expect(first.headers.get("x-powered-by")).toBe("Pyris");

    for (const inm of [tag!, "*", `W/${tag!}`, `"deadbeef", ${tag!}`]) {
      const notMod = await app.request("/etag/hello", {
        headers: { "if-none-match": inm },
      });
      expect(notMod.status).toBe(304);
      expect(notMod.headers.get("etag")).toBe(tag);
      expect(notMod.headers.get("x-powered-by")).toBe("Pyris");
    }

    const head = await app.request("/etag/hello", { method: "HEAD" });
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
    expect(head.headers.get("etag")).toBe(tag);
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

  test("hono/basic-auth fuses at compile time with exact 401/200 parity and prunes import", async () => {
    const denied = await app.request("/basic/secret");
    expect(denied.status).toBe(401);
    expect(denied.headers.get("www-authenticate")).toBe('Basic realm="Vault"');
    expect(await denied.text()).toBe("Unauthorized");

    const wrong = await app.request("/basic/secret", {
      headers: { authorization: `Basic ${btoa("admin:wrong")}` },
    });
    expect(wrong.status).toBe(401);

    const ok = await app.request("/basic/secret", {
      headers: { authorization: `Basic ${btoa("admin:pw")}` },
    });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ vault: true });

    const okLower = await app.request("/basic/secret", {
      headers: { authorization: `  basic   ${btoa("admin:pw")}  ` },
    });
    expect(okLower.status).toBe(200);

    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).toContain('Basic YWRtaW46cHc=');
    expect(compiled).toContain('case "/basic/secret":');
  });

  test("custom secureHeaders({ ... }) options fold statically at compile time", async () => {
    const res = await app.request("/custom-sec/info");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ secured: true });
    // Onion model: outer global secureHeaders() runs after inner custom secureHeaders(),
    // while inner's Content-Security-Policy is preserved and folded into static __HDR_N.
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("content-security-policy")).toBe("default-src 'self'");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });

  test("zero-context async POST handler inlines await c.req.json() with destructuring, early return, and error handling", async () => {
    const created = await app.request("/async-items/42", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "pyris" }),
    });
    expect(created.status).toBe(201);
    expect(await created.json()).toEqual({ id: "42", name: "pyris" });
    expect(created.headers.get("x-powered-by")).toBe("Pyris");

    const bad = await app.request("/async-items/42", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(bad.status).toBe(400);
    expect(await bad.json()).toEqual({ error: "missing" });

    const malformed = await app.request("/async-items/42", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not-json",
    });
    expect(malformed.status).toBe(500);

    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).toContain("await request.json()");
  });

  test("Round 22: hono/request-id fuses AOT with c.get/c.var promotion", async () => {
    const generated = await app.request("/req-id/echo");
    expect(generated.status).toBe(200);
    const hdrId = generated.headers.get("x-request-id");
    expect(hdrId).toBeTruthy();
    expect(await generated.json()).toEqual({ id: hdrId, v: hdrId });

    const echoed = await app.request("/req-id/echo", {
      headers: { "X-Request-Id": "req-abc-123" },
    });
    expect(echoed.status).toBe(200);
    expect(echoed.headers.get("x-request-id")).toBe("req-abc-123");
    expect(await echoed.json()).toEqual({ id: "req-abc-123", v: "req-abc-123" });

    // Invalid chars or length > limitLength must regenerate a fresh UUID
    const invalid = await app.request("/req-id/echo", {
      headers: { "X-Request-Id": "bad id with spaces!" },
    });
    expect(invalid.status).toBe(200);
    const newId = invalid.headers.get("x-request-id");
    expect(newId).toBeTruthy();
    expect(newId).not.toBe("bad id with spaces!");

    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).toContain("crypto.randomUUID()");
    expect(compiled).toContain('__r.headers.set("x-request-id", __pyris_req_id)');
  });

  test("Round 23: custom c.set middleware fuses Zero-Context with c.get/c.var promotion & inner override", async () => {
    const def = await app.request("/ctx/info");
    expect(def.status).toBe(200);
    expect(def.headers.get("x-ctx-fused")).toBe("yes");
    expect(await def.json()).toEqual({ tenant: "public", role: "member" });

    const withTenant = await app.request("/ctx/info", {
      headers: { "x-tenant": "acme" },
    });
    expect(withTenant.status).toBe(200);
    expect(await withTenant.json()).toEqual({ tenant: "acme", role: "member" });

    const admin = await app.request("/ctx/admin/info", {
      headers: { "x-tenant": "acme", cookie: "sid=tok-99" },
    });
    expect(admin.status).toBe(200);
    expect(admin.headers.get("x-ctx-fused")).toBe("yes");
    expect(await admin.json()).toEqual({ tenant: "acme", role: "admin", session: "tok-99" });

    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).toContain("const __pyris_var_0 =");
    expect(compiled).toContain('case "/ctx/admin/info":');
    expect(compiled).toContain('__pyris_get_cookie(request, "sid")');
  });

  test("Round 24: custom guard middleware (local const + early return + HTTPException) fuses Zero-Context", async () => {
    const unauth = await app.request("/guard/admin/stats");
    expect(unauth.status).toBe(401);
    expect(await unauth.json()).toEqual({ error: "Unauthorized" });
    expect(unauth.headers.get("x-powered-by")).toBe("Pyris");
    expect(unauth.headers.get("x-guard-pre")).toBe("checked");
    expect(unauth.headers.get("x-guard-post")).toBeNull();

    const forbidden = await app.request("/guard/admin/stats", {
      headers: { "x-api-key": "secret-key" },
    });
    expect(forbidden.status).toBe(403);
    expect(await forbidden.text()).toBe("Admin only");
    expect(forbidden.headers.get("x-powered-by")).toBe("Pyris");
    expect(forbidden.headers.get("x-guard-post")).toBe("after");

    const ok = await app.request("/guard/admin/stats", {
      headers: { "x-api-key": "secret-key", "x-admin-key": "root" },
    });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ apiKey: "secret-key", adminKey: "root" });
    expect(ok.headers.get("x-guard-pre")).toBe("checked");
    expect(ok.headers.get("x-guard-post")).toBe("after");

    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).toContain('case "/guard/admin/stats":');
    expect(compiled).toContain('"Admin only"');
  });

  test("Round 25: hono/cors fuses Zero-Context with origin matching, credentials, exposeHeaders & array origins", async () => {
    // Disallowed origin on /api/ping must NOT receive Access-Control-Allow-Origin, but MUST receive Vary: Origin
    const badOrigin = await app.request("/api/ping", {
      headers: { origin: "https://evil.com" },
    });
    expect(badOrigin.status).toBe(200);
    expect(badOrigin.headers.get("access-control-allow-origin")).toBeNull();
    expect(badOrigin.headers.get("vary")).toContain("Origin");

    // Array origin + credentials + exposeHeaders + maxAge
    const okA = await app.request("/cors-multi/data", {
      headers: { origin: "https://b.example.com" },
    });
    expect(okA.status).toBe(200);
    expect(await okA.json()).toEqual({ multi: true });
    expect(okA.headers.get("access-control-allow-origin")).toBe("https://b.example.com");
    expect(okA.headers.get("access-control-allow-credentials")).toBe("true");
    expect(okA.headers.get("access-control-expose-headers")).toBe("X-Total");
    expect(okA.headers.get("vary")).toContain("Origin");

    const preflight = await app.request("/cors-multi/data", {
      method: "OPTIONS",
      headers: {
        origin: "https://a.example.com",
        "access-control-request-headers": "X-Custom, Authorization",
      },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe("https://a.example.com");
    expect(preflight.headers.get("access-control-allow-methods")).toBe("GET,POST");
    expect(preflight.headers.get("access-control-allow-headers")).toBe("X-Custom,Authorization");
    expect(preflight.headers.get("access-control-max-age")).toBe("300");

    // Verify Zero-Context fusion on /api/ping and /cors-multi/data (no __PyrisContext)
    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).toContain('case "/api/ping": { const __h = request.headers.get("origin") === "https://example.com"');
    expect(compiled).toContain('case "/cors-multi/data":');
  });

  test("Round 26: async custom middleware with await + guard + c.set fuses Zero-Context", async () => {
    const noCookie = await app.request("/async-auth/me");
    expect(noCookie.status).toBe(401);
    expect(await noCookie.json()).toEqual({ error: "No session" });
    expect(noCookie.headers.get("x-powered-by")).toBe("Pyris");

    const badCookie = await app.request("/async-auth/me", {
      headers: { cookie: "sid=expired" },
    });
    expect(badCookie.status).toBe(401);
    expect(await badCookie.json()).toEqual({ error: "Invalid session" });

    const ok = await app.request("/async-auth/me", {
      headers: { cookie: "sid=valid-tok" },
    });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ user: { id: "u1", role: "editor" } });
    expect(ok.headers.get("x-powered-by")).toBe("Pyris");

    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).toContain('case "/async-auth/me":');
    expect(compiled).toContain("await verifySession(");
  });

  test("Round 27: dedicated OPTIONS CORS preflight fast path even when async mw blocks 404 fusion", async () => {
    const preflight = await app.request("/api/hello", {
      method: "OPTIONS",
      headers: { origin: "https://example.com" },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe("https://example.com");
    expect(preflight.headers.get("access-control-allow-methods")).toBe("GET,POST,OPTIONS");
    expect(preflight.headers.get("x-powered-by")).toBe("Pyris");

    const multiPreflight = await app.request("/cors-multi/data", {
      method: "OPTIONS",
      headers: {
        origin: "https://b.example.com",
        "access-control-request-headers": "X-Custom, Authorization",
      },
    });
    expect(multiPreflight.status).toBe(204);
    expect(multiPreflight.headers.get("access-control-allow-origin")).toBe("https://b.example.com");
    expect(multiPreflight.headers.get("access-control-allow-headers")).toBe("X-Custom,Authorization");
    expect(multiPreflight.headers.get("access-control-allow-credentials")).toBe("true");
    expect(multiPreflight.headers.get("x-powered-by")).toBe("Pyris");

    const compiled = readFileSync(new URL("./dist/hono-middleware.js", import.meta.url), "utf8");
    expect(compiled).not.toContain("class __PyrisContext");
    expect(compiled).toContain('if (pathname === "/api" || pathname.startsWith("/api/")) { if (method === "OPTIONS") return new Response(null,');
  });
});
