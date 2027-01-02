import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

  test("fuses conditional pre-next if/else-if/else custom middlewares with c.set() and guards Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/custom-if-mw-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;

    const src = `
import { Hono } from "hono";
import { except } from "hono/combine";
import { HTTPException } from "hono/http-exception";

async function lookupUser(tok: string): Promise<string | null> {
  await Promise.resolve();
  if (tok === "good") return "alice";
  return null;
}

const app = new Hono<{
  Variables: {
    tier?: string;
    badge?: string;
    role?: string;
    user?: string;
  };
}>();

// 1. if / else if / else with partial c.set() (badge only set in pro branch)
app.use("/t1/*", async (c, next) => {
  const plan = c.req.header("x-plan");
  if (plan === "pro") {
    c.set("tier", "pro");
    c.set("badge", "gold");
  } else if (plan === "plus") {
    c.set("tier", "plus");
  } else {
    c.set("tier", "free");
  }
  await next();
});
app.get("/t1/info", (c) => c.json({ tier: c.get("tier"), badge: c.get("badge") }));

// 2. Outer c.set() shadowed by one-sided if + reading outer c.get() before overwrite
app.use("/t2/*", async (c, next) => {
  c.set("role", "base");
  await next();
});
app.use("/t2/*", async (c, next) => {
  const promo = c.req.header("x-promo");
  if (promo) {
    const prev = c.get("role");
    c.set("role", \`\${prev}->\${promo}\`);
  }
  await next();
});
app.get("/t2/me", (c) => c.json({ role: c.get("role") }));

// 3. Async if/else with local const, await, nested early-return guard, and c.set()
app.use("/t3/*", async (c, next) => {
  const tok = c.req.header("x-token");
  if (tok) {
    const u = await lookupUser(tok);
    if (!u) {
      return c.json({ error: "invalid-token" }, 401);
    }
    c.set("user", u);
  } else {
    c.set("user", "anon");
  }
  await next();
});
app.get("/t3/whoami", (c) => c.json({ user: c.get("user") }));

// 4. Direct return/throw in else branch + pre-header preservation
app.use("/t4/*", async (c, next) => {
  c.header("x-mw", "t4");
  if (c.req.header("x-allow") === "1") {
    c.set("role", "allowed");
  } else {
    throw new HTTPException(403, { message: "nope" });
  }
  await next();
});
app.get("/t4/secret", (c) => c.json({ role: c.get("role") }));

// 5. except(cond, customIfMw) bypass preserves outer c.set() & undefined parity
app.use("/t5/*", async (c, next) => {
  c.set("role", "outer");
  await next();
});
app.use(
  "/t5/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    async (c, next) => {
      if (c.req.header("x-staff") === "1") {
        c.set("role", "staff");
        c.set("badge", "blue");
      } else {
        c.set("role", "guest");
      }
      await next();
    },
  ),
);
app.get("/t5/check", (c) => c.json({ role: c.get("role"), badge: c.get("badge") }));

export default app;
`;

    try {
      writeFileSync(srcPath, src);
      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const buildProc = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "--fail-on-fallback", "-o", outPath],
        { cwd: process.cwd() },
      );
      if (buildProc.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${buildProc.stdout.toString()}\n${buildProc.stderr.toString()}`,
        );
      }

      const compiled = readFileSync(outPath, "utf8");
      expect(compiled).not.toContain("class __PyrisContext");
      expect(compiled).not.toContain('from "hono/combine"');
      expect(compiled).not.toContain('from "hono/http-exception"');

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("x-mw"), `${label} x-mw`).toBe(hRes.headers.get("x-mw"));
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label} body`).toBe(hBody);
        return { status: pRes.status, body: pBody };
      };

      // 1. t1
      expect((await check("t1 pro", new Request("http://localhost/t1/info", { headers: { "x-plan": "pro" } }))).body).toBe('{"tier":"pro","badge":"gold"}');
      expect((await check("t1 plus", new Request("http://localhost/t1/info", { headers: { "x-plan": "plus" } }))).body).toBe('{"tier":"plus"}');
      expect((await check("t1 free", new Request("http://localhost/t1/info"))).body).toBe('{"tier":"free"}');

      // 2. t2
      expect((await check("t2 no promo", new Request("http://localhost/t2/me"))).body).toBe('{"role":"base"}');
      expect((await check("t2 promo", new Request("http://localhost/t2/me", { headers: { "x-promo": "vip" } }))).body).toBe('{"role":"base->vip"}');

      // 3. t3
      expect((await check("t3 anon", new Request("http://localhost/t3/whoami"))).body).toBe('{"user":"anon"}');
      expect((await check("t3 good", new Request("http://localhost/t3/whoami", { headers: { "x-token": "good" } }))).body).toBe('{"user":"alice"}');
      expect((await check("t3 bad", new Request("http://localhost/t3/whoami", { headers: { "x-token": "bad" } }))).status).toBe(401);

      // 4. t4
      expect((await check("t4 allow", new Request("http://localhost/t4/secret", { headers: { "x-allow": "1" } }))).body).toBe('{"role":"allowed"}');
      expect((await check("t4 deny", new Request("http://localhost/t4/secret"))).status).toBe(403);

      // 5. t5
      expect((await check("t5 bypass", new Request("http://localhost/t5/check", { headers: { "x-bypass": "1" } }))).body).toBe('{"role":"outer"}');
      expect((await check("t5 staff", new Request("http://localhost/t5/check", { headers: { "x-staff": "1" } }))).body).toBe('{"role":"staff","badge":"blue"}');
      expect((await check("t5 guest", new Request("http://localhost/t5/check"))).body).toBe('{"role":"guest"}');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Zero-Context AOT fuses mutable let declarations and reassignments in pre/post-next custom middlewares (Differential vs Hono v5)", async () => {
    const dir = mkdtempSync(new URL("./dist/custom-let-mw-", import.meta.url).pathname);
    try {
      const srcPath = `${dir}/app.ts`;
      const outPath = `${dir}/app.pyris.js`;
      writeFileSync(
        srcPath,
        `import { Hono } from "hono";
import { except } from "hono/combine";

async function lookupUser(token: string): Promise<string | null> {
  if (token === "good") return "alice";
  return null;
}

const app = new Hono<{ Variables: { tier?: string; user?: string; role?: string } }>();

// 1. Pre-next mutable let + if/else if/else reassignment + c.set snapshot + post-c.set mutation read in post-next
app.use("/t1/*", async (c, next) => {
  let tier = "free";
  const plan = c.req.header("x-plan");
  if (plan === "pro") {
    tier = "pro";
  } else if (plan === "plus") {
    tier = "plus";
  }
  c.set("tier", tier);
  tier += ":post";
  await next();
  c.header("x-final-tier", tier);
});
app.get("/t1/info", (c) => c.json({ tier: c.get("tier") }));

// 2. Pre-next uninitialized let + async await in if/else + early guard + c.set
app.use("/t2/*", async (c, next) => {
  let user;
  const tok = c.req.header("x-token");
  if (tok) {
    const resolved = await lookupUser(tok);
    if (!resolved) return c.text("unauthorized", 401);
    user = resolved;
  } else {
    user = "anon";
  }
  c.set("user", user);
  await next();
});
app.get("/t2/whoami", (c) => c.json({ user: c.get("user") }));

// 3. Post-next mutable let + if/else if/else on c.res.status + compound += and ++
app.use("/t3/*", async (c, next) => {
  let tag = "base";
  if (c.req.header("x-mark") === "1") {
    tag += "-marked";
  }
  await next();
  let level = "ok";
  let steps = 0;
  steps++;
  if (c.res.status >= 500) {
    level = "err";
    steps++;
  } else if (c.res.status >= 400) {
    level = "warn";
    steps += 2;
  }
  level += ":" + String(steps);
  c.header("x-tag", tag);
  c.header("x-level", level);
});
app.get("/t3/ok", (c) => c.text("ok"));
app.get("/t3/bad", (c) => c.text("bad", 400));
app.get("/t3/err", (c) => c.text("err", 500));

// 4. except(cond, customLetMw) with pre-to-post shared let hoisting
app.use("/t4/*", async (c, next) => {
  c.set("role", "outer");
  await next();
});
app.use(
  "/t4/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    async (c, next) => {
      let role = "guest";
      if (c.req.header("x-staff") === "1") {
        role = "staff";
      }
      c.set("role", role);
      await next();
      c.header("x-mw-role", role);
    },
  ),
);
app.get("/t4/check", (c) => c.json({ role: c.get("role") }));

export default app;
`,
        "utf8",
      );

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const res = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "-o", outPath, "--fail-on-fallback"],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      expect(res.exitCode, `pyris build failed:\n${res.stderr.toString()}`).toBe(0);

      const compiled = readFileSync(outPath, "utf8");
      expect(compiled).not.toContain("class __PyrisContext");
      expect(compiled).not.toContain('from "hono/combine"');

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);

      const check = async (label: string, req: Request, hdrs: string[] = []) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of hdrs) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label} body`).toBe(hBody);
        return { status: pRes.status, body: pBody, headers: pRes.headers };
      };

      // 1. t1: snapshot semantics (c.set sees pre-mutation value; post-next sees mutated value)
      const t1Pro = await check("t1 pro", new Request("http://localhost/t1/info", { headers: { "x-plan": "pro" } }), ["x-final-tier"]);
      expect(t1Pro.body).toBe('{"tier":"pro"}');
      expect(t1Pro.headers.get("x-final-tier")).toBe("pro:post");
      const t1Plus = await check("t1 plus", new Request("http://localhost/t1/info", { headers: { "x-plan": "plus" } }), ["x-final-tier"]);
      expect(t1Plus.body).toBe('{"tier":"plus"}');
      expect(t1Plus.headers.get("x-final-tier")).toBe("plus:post");
      const t1Free = await check("t1 free", new Request("http://localhost/t1/info"), ["x-final-tier"]);
      expect(t1Free.body).toBe('{"tier":"free"}');
      expect(t1Free.headers.get("x-final-tier")).toBe("free:post");

      // 2. t2: uninitialized let + async await + guard
      expect((await check("t2 anon", new Request("http://localhost/t2/whoami"))).body).toBe('{"user":"anon"}');
      expect((await check("t2 good", new Request("http://localhost/t2/whoami", { headers: { "x-token": "good" } }))).body).toBe('{"user":"alice"}');
      expect((await check("t2 bad", new Request("http://localhost/t2/whoami", { headers: { "x-token": "bad" } }))).status).toBe(401);

      // 3. t3: post-next let + status branches + += / ++
      const t3Ok = await check("t3 ok", new Request("http://localhost/t3/ok", { headers: { "x-mark": "1" } }), ["x-tag", "x-level"]);
      expect(t3Ok.headers.get("x-tag")).toBe("base-marked");
      expect(t3Ok.headers.get("x-level")).toBe("ok:1");
      const t3Bad = await check("t3 bad", new Request("http://localhost/t3/bad"), ["x-tag", "x-level"]);
      expect(t3Bad.headers.get("x-tag")).toBe("base");
      expect(t3Bad.headers.get("x-level")).toBe("warn:3");
      const t3Err = await check("t3 err", new Request("http://localhost/t3/err"), ["x-tag", "x-level"]);
      expect(t3Err.headers.get("x-level")).toBe("err:2");

      // 4. t4: except(cond, customLetMw)
      const t4Bypass = await check("t4 bypass", new Request("http://localhost/t4/check", { headers: { "x-bypass": "1" } }), ["x-mw-role"]);
      expect(t4Bypass.body).toBe('{"role":"outer"}');
      expect(t4Bypass.headers.get("x-mw-role")).toBeNull();
      const t4Staff = await check("t4 staff", new Request("http://localhost/t4/check", { headers: { "x-staff": "1" } }), ["x-mw-role"]);
      expect(t4Staff.body).toBe('{"role":"staff"}');
      expect(t4Staff.headers.get("x-mw-role")).toBe("staff");
      const t4Guest = await check("t4 guest", new Request("http://localhost/t4/check"), ["x-mw-role"]);
      expect(t4Guest.body).toBe('{"role":"guest"}');
      expect(t4Guest.headers.get("x-mw-role")).toBe("guest");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Zero-Context AOT fuses try/catch/finally wrapping await next() and post-next try/catch/finally", async () => {
    const dir = mkdtempSync(new URL("./dist/custom-try-finally-", import.meta.url).pathname);
    try {
      const srcPath = `${dir}/app.ts`;
      const outPath = `${dir}/app.pyris.js`;
      writeFileSync(
        srcPath,
        `import { Hono } from "hono";
import { except } from "hono/combine";

function maybeFail(flag: string | undefined, status: number): string {
  if (flag === "1") throw new Error("audit-fail:" + String(status));
  return "ok:" + String(status);
}

const app = new Hono();

// 1. try { await next(); ... } finally { ... } with pre-to-post const/let hoisting + trailing stmt
app.use("/t1/*", async (c, next) => {
  const tag = c.req.header("x-tag") ?? "def";
  let outcome = "pending";
  try {
    await next();
    outcome = c.res.status < 400 ? "pass" : "fail";
  } finally {
    c.header("x-outcome", tag + ":" + outcome);
  }
  c.header("x-after-try", "done");
});
app.get("/t1/ok", (c) => c.text("ok"));
app.get("/t1/bad", (c) => c.text("bad", 400));

// 2. try { await next(); maybeFail(...); } catch (err) { ... } finally { ... }
app.use("/t2/*", async (c, next) => {
  let state = "init";
  try {
    await next();
    state = maybeFail(c.req.header("x-boom"), c.res.status);
  } catch (err) {
    state = "caught:" + (err instanceof Error ? err.message : String(err));
  } finally {
    c.header("x-state", state);
    c.header("x-finally", "ran");
  }
});
app.get("/t2/check", (c) => c.text("checked"));

// 3. Post-next try/catch/finally with bare ES2019 catch
app.use("/t3/*", async (c, next) => {
  await next();
  let note = "clean";
  try {
    maybeFail(c.req.header("x-boom"), c.res.status);
  } catch {
    note = "bare-caught";
  } finally {
    c.header("x-note", note);
  }
});
app.get("/t3/item", (c) => c.text("item"));

// 4. except(cond, customTryFinallyMw)
app.use(
  "/t4/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    async (c, next) => {
      const prefix = c.req.header("x-prefix") ?? "p";
      try {
        await next();
      } finally {
        c.header("x-wrapped", prefix + ":" + String(c.res.status));
      }
    },
  ),
);
app.get("/t4/ping", (c) => c.text("pong"));

export default app;
`,
        "utf8",
      );

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const res = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "-o", outPath, "--fail-on-fallback"],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      expect(res.exitCode, `pyris build failed:\n${res.stderr.toString()}`).toBe(0);

      const compiled = readFileSync(outPath, "utf8");
      expect(compiled).not.toContain("class __PyrisContext");
      expect(compiled).not.toContain('from "hono/combine"');

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);

      const check = async (label: string, req: Request, hdrs: string[] = []) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of hdrs) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label} body`).toBe(hBody);
        return { status: pRes.status, body: pBody, headers: pRes.headers };
      };

      // 1. t1: try { await next(); } finally { ... } + trailing stmt + 404
      const t1Ok = await check("t1 ok", new Request("http://localhost/t1/ok", { headers: { "x-tag": "api" } }), ["x-outcome", "x-after-try"]);
      expect(t1Ok.headers.get("x-outcome")).toBe("api:pass");
      expect(t1Ok.headers.get("x-after-try")).toBe("done");
      const t1Bad = await check("t1 bad", new Request("http://localhost/t1/bad"), ["x-outcome", "x-after-try"]);
      expect(t1Bad.headers.get("x-outcome")).toBe("def:fail");
      const t1Nf = await check("t1 404", new Request("http://localhost/t1/missing"), ["x-outcome", "x-after-try"]);
      expect(t1Nf.status).toBe(404);
      expect(t1Nf.headers.get("x-outcome")).toBe("def:fail");

      // 2. t2: try { await next(); maybeFail(); } catch (err) { ... } finally { ... }
      const t2Ok = await check("t2 ok", new Request("http://localhost/t2/check"), ["x-state", "x-finally"]);
      expect(t2Ok.headers.get("x-state")).toBe("ok:200");
      expect(t2Ok.headers.get("x-finally")).toBe("ran");
      const t2Boom = await check("t2 boom", new Request("http://localhost/t2/check", { headers: { "x-boom": "1" } }), ["x-state", "x-finally"]);
      expect(t2Boom.headers.get("x-state")).toBe("caught:audit-fail:200");
      expect(t2Boom.headers.get("x-finally")).toBe("ran");

      // 3. t3: post-next try/catch/finally with bare catch
      const t3Ok = await check("t3 ok", new Request("http://localhost/t3/item"), ["x-note"]);
      expect(t3Ok.headers.get("x-note")).toBe("clean");
      const t3Boom = await check("t3 boom", new Request("http://localhost/t3/item", { headers: { "x-boom": "1" } }), ["x-note"]);
      expect(t3Boom.headers.get("x-note")).toBe("bare-caught");

      // 4. t4: except(cond, customTryFinallyMw)
      const t4Skip = await check("t4 skip", new Request("http://localhost/t4/ping", { headers: { "x-skip": "1" } }), ["x-wrapped"]);
      expect(t4Skip.headers.get("x-wrapped")).toBeNull();
      const t4Run = await check("t4 run", new Request("http://localhost/t4/ping", { headers: { "x-prefix": "go" } }), ["x-wrapped"]);
      expect(t4Run.headers.get("x-wrapped")).toBe("go:200");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Zero-Context AOT fuses pre-next try/catch/finally with async c.set, early-return catch, nested JSON.parse, and except()", async () => {
    const dir = mkdtempSync(new URL("./dist/custom-pre-try-", import.meta.url).pathname);
    try {
      const srcPath = `${dir}/app.ts`;
      const outPath = `${dir}/app.pyris.js`;
      writeFileSync(
        srcPath,
        `import { Hono } from "hono";
import { except } from "hono/combine";

async function verifySession(tok: string): Promise<string> {
  if (tok === "good") return "alice";
  throw new Error("bad-token:" + tok);
}

const app = new Hono<{ Variables: { user?: string; theme?: string; stage?: string } }>();

// 1. Async pre-next try/catch with c.set() in try and early return c.json() in catch
app.use("/t1/*", async (c, next) => {
  const tok = c.req.header("x-token") ?? "";
  try {
    const user = await verifySession(tok);
    c.set("user", user);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : String(err) }, 401);
  }
  await next();
});
app.get("/t1/me", (c) => c.json({ user: c.get("user") }));

// 2. Nested pre-next try { JSON.parse } catch {} inside if with let mutation
app.use("/t2/*", async (c, next) => {
  let theme = "light";
  const raw = c.req.header("x-prefs");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.theme === "string") {
        theme = parsed.theme;
      }
    } catch {
      theme = "fallback";
    }
  }
  c.set("theme", theme);
  await next();
});
app.get("/t2/prefs", (c) => c.json({ theme: c.get("theme") }));

// 3. Pre-next try/catch/finally with c.set() in try/catch and let update in finally read post-next
app.use("/t3/*", async (c, next) => {
  let fin = "no";
  const tok = c.req.header("x-token") ?? "";
  try {
    const u = await verifySession(tok);
    c.set("stage", "ok:" + u);
  } catch (e) {
    c.set("stage", "err:" + (e instanceof Error ? e.message : String(e)));
  } finally {
    fin = "yes";
  }
  await next();
  c.header("x-fin", fin);
});
app.get("/t3/check", (c) => c.json({ stage: c.get("stage") }));

// 4. except(cond, customPreTryMw) with outer c.set() shadowing
app.use("/t4/*", async (c, next) => {
  c.set("user", "outer");
  await next();
});
app.use(
  "/t4/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    async (c, next) => {
      try {
        const u = await verifySession(c.req.header("x-token") ?? "");
        c.set("user", u);
      } catch {
        return c.text("denied", 403);
      }
      await next();
    },
  ),
);
app.get("/t4/who", (c) => c.json({ user: c.get("user") }));

export default app;
`,
        "utf8",
      );

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const res = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "-o", outPath, "--fail-on-fallback"],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      expect(res.exitCode, `pyris build failed:\n${res.stderr.toString()}`).toBe(0);

      const compiled = readFileSync(outPath, "utf8");
      expect(compiled).not.toContain("class __PyrisContext");
      expect(compiled).not.toContain('from "hono/combine"');

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);

      const check = async (label: string, req: Request, hdrs: string[] = []) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of hdrs) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label} body`).toBe(hBody);
        return { status: pRes.status, body: pBody, headers: pRes.headers };
      };

      // 1. t1: async try/catch auth + 404
      expect((await check("t1 good", new Request("http://localhost/t1/me", { headers: { "x-token": "good" } }))).body).toBe('{"user":"alice"}');
      const t1Bad = await check("t1 bad", new Request("http://localhost/t1/me", { headers: { "x-token": "nope" } }));
      expect(t1Bad.status).toBe(401);
      expect(t1Bad.body).toBe('{"error":"bad-token:nope"}');
      expect((await check("t1 404 bad", new Request("http://localhost/t1/missing", { headers: { "x-token": "x" } }))).status).toBe(401);
      expect((await check("t1 404 good", new Request("http://localhost/t1/missing", { headers: { "x-token": "good" } }))).status).toBe(404);

      // 2. t2: nested JSON.parse try/catch
      expect((await check("t2 none", new Request("http://localhost/t2/prefs"))).body).toBe('{"theme":"light"}');
      expect((await check("t2 valid", new Request("http://localhost/t2/prefs", { headers: { "x-prefs": '{"theme":"dark"}' } }))).body).toBe('{"theme":"dark"}');
      expect((await check("t2 invalid", new Request("http://localhost/t2/prefs", { headers: { "x-prefs": "{bad" } }))).body).toBe('{"theme":"fallback"}');

      // 3. t3: try/catch/finally + post-next header
      const t3Ok = await check("t3 ok", new Request("http://localhost/t3/check", { headers: { "x-token": "good" } }), ["x-fin"]);
      expect(t3Ok.body).toBe('{"stage":"ok:alice"}');
      expect(t3Ok.headers.get("x-fin")).toBe("yes");
      const t3Err = await check("t3 err", new Request("http://localhost/t3/check", { headers: { "x-token": "z" } }), ["x-fin"]);
      expect(t3Err.body).toBe('{"stage":"err:bad-token:z"}');
      expect(t3Err.headers.get("x-fin")).toBe("yes");

      // 4. t4: except(cond, customPreTryMw)
      expect((await check("t4 bypass", new Request("http://localhost/t4/who", { headers: { "x-bypass": "1" } }))).body).toBe('{"user":"outer"}');
      expect((await check("t4 good", new Request("http://localhost/t4/who", { headers: { "x-token": "good" } }))).body).toBe('{"user":"alice"}');
      expect((await check("t4 denied", new Request("http://localhost/t4/who", { headers: { "x-token": "bad" } }))).status).toBe(403);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("custom pre-next and post-next switch statements (fall-through, early return, async, pre->post let hoisting, 404, except) fuse to Zero-Context and match Hono v5", async () => {
    const dir = mkdtempSync(new URL("./dist/custom-switch-", import.meta.url).pathname);
    try {
      const src = `
import { Hono } from "hono";
import { except } from "hono/combine";

async function lookupQuota(tier: string): Promise<string> {
  return tier === "vip" ? "9999" : "500";
}

const app = new Hono();

// 1. Pre-next switch with fall-through, early return, let assignment, c.set(), pre->post let hoisting, and 404
app.use("/s1/*", async (c, next) => {
  const tier = c.req.header("x-tier") ?? "free";
  let limit = "10";
  switch (tier) {
    case "pro":
      limit = "100";
      c.set("plan", "pro");
      break;
    case "biz":
    case "enterprise":
      limit = "1000";
      c.set("plan", "ent");
      break;
    case "banned":
      return c.json({ error: "banned" }, 403);
    default:
      limit = "10";
      c.set("plan", "free");
  }
  await next();
  c.header("x-rate-limit", limit);
});
app.get("/s1/info", (c) => c.json({ plan: c.get("plan") }));

// 2. Post-next switch with fall-through and dynamic header setting
app.use("/s2/*", async (c, next) => {
  const kind = c.req.header("x-kind") ?? "std";
  await next();
  switch (kind) {
    case "alpha":
    case "beta":
      c.header("x-channel", "preview");
      break;
    case "canary":
      c.header("x-channel", "canary");
      break;
    default:
      c.header("x-channel", "stable");
  }
});
app.get("/s2/ping", (c) => c.text("pong"));

// 3. Async pre-next switch wrapped in except() + outer default c.set()
app.use("/s3/*", async (c, next) => {
  c.set("quota", "default");
  await next();
});
app.use(
  "/s3/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    async (c, next) => {
      const role = c.req.header("x-role") ?? "guest";
      switch (role) {
        case "vip": {
          const q = await lookupQuota("vip");
          c.set("quota", q);
          break;
        }
        case "blocked":
          return c.text("denied", 403);
        default: {
          const q = await lookupQuota("other");
          c.set("quota", q);
        }
      }
      await next();
    },
  ),
);
app.get("/s3/quota", (c) => c.json({ quota: c.get("quota") }));

export default app;
`;
      const entryPath = `${dir}/app.ts`;
      const outPath = `${dir}/app.pyris.js`;
      writeFileSync(entryPath, src, "utf8");

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const proc = Bun.spawnSync(
        [pyrisBin, "build", entryPath, "-o", outPath, "--fail-on-fallback"],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      if (proc.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${proc.stdout.toString()}\n${proc.stderr.toString()}`,
        );
      }

      const code = readFileSync(outPath, "utf-8");
      expect(code).not.toContain("__PyrisContext");

      const [honoMod, pyrisMod] = await Promise.all([
        import(`${entryPath}?t=${Date.now()}`),
        import(`${outPath}?t=${Date.now()}`),
      ]);

      const check = async (label: string, req: Request, hdrs: string[] = []) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of hdrs) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label} body`).toBe(hBody);
        return { status: pRes.status, body: pBody, headers: pRes.headers };
      };

      // 1. s1: pre-next switch + fall-through + early return + 404
      const s1Pro = await check("s1 pro", new Request("http://localhost/s1/info", { headers: { "x-tier": "pro" } }), ["x-rate-limit"]);
      expect(s1Pro.body).toBe('{"plan":"pro"}');
      expect(s1Pro.headers.get("x-rate-limit")).toBe("100");

      const s1Biz = await check("s1 biz", new Request("http://localhost/s1/info", { headers: { "x-tier": "biz" } }), ["x-rate-limit"]);
      expect(s1Biz.body).toBe('{"plan":"ent"}');
      expect(s1Biz.headers.get("x-rate-limit")).toBe("1000");

      const s1Ent = await check("s1 ent", new Request("http://localhost/s1/info", { headers: { "x-tier": "enterprise" } }), ["x-rate-limit"]);
      expect(s1Ent.body).toBe('{"plan":"ent"}');
      expect(s1Ent.headers.get("x-rate-limit")).toBe("1000");

      const s1Ban = await check("s1 banned", new Request("http://localhost/s1/info", { headers: { "x-tier": "banned" } }));
      expect(s1Ban.status).toBe(403);
      expect(s1Ban.body).toBe('{"error":"banned"}');

      const s1Def = await check("s1 default", new Request("http://localhost/s1/info"), ["x-rate-limit"]);
      expect(s1Def.body).toBe('{"plan":"free"}');
      expect(s1Def.headers.get("x-rate-limit")).toBe("10");

      const s1NfBan = await check("s1 404 banned", new Request("http://localhost/s1/missing", { headers: { "x-tier": "banned" } }));
      expect(s1NfBan.status).toBe(403);
      const s1NfPro = await check("s1 404 pro", new Request("http://localhost/s1/missing", { headers: { "x-tier": "pro" } }), ["x-rate-limit"]);
      expect(s1NfPro.status).toBe(404);
      expect(s1NfPro.headers.get("x-rate-limit")).toBe("100");

      // 2. s2: post-next switch + fall-through
      expect((await check("s2 alpha", new Request("http://localhost/s2/ping", { headers: { "x-kind": "alpha" } }), ["x-channel"])).headers.get("x-channel")).toBe("preview");
      expect((await check("s2 beta", new Request("http://localhost/s2/ping", { headers: { "x-kind": "beta" } }), ["x-channel"])).headers.get("x-channel")).toBe("preview");
      expect((await check("s2 canary", new Request("http://localhost/s2/ping", { headers: { "x-kind": "canary" } }), ["x-channel"])).headers.get("x-channel")).toBe("canary");
      expect((await check("s2 default", new Request("http://localhost/s2/ping"), ["x-channel"])).headers.get("x-channel")).toBe("stable");

      // 3. s3: async pre-next switch in except()
      expect((await check("s3 skip", new Request("http://localhost/s3/quota", { headers: { "x-skip": "1" } }))).body).toBe('{"quota":"default"}');
      expect((await check("s3 vip", new Request("http://localhost/s3/quota", { headers: { "x-role": "vip" } }))).body).toBe('{"quota":"9999"}');
      expect((await check("s3 other", new Request("http://localhost/s3/quota", { headers: { "x-role": "std" } }))).body).toBe('{"quota":"500"}');
      expect((await check("s3 blocked", new Request("http://localhost/s3/quota", { headers: { "x-role": "blocked" } }))).status).toBe(403);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("post-next c.res replacement (body transform, header/Set-Cookie preservation, c.res = undefined clear, HEAD, 404, onion outer, except) fuses to Zero-Context and matches Hono v5", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL(`./dist/post-cres-fusion-${Date.now()}-${Math.random().toString(36).slice(2)}/`, import.meta.url).pathname;
    const srcPath = `${dir}app.ts`;
    const outPath = `${dir}app.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const src = `
import { Hono } from "hono";
import { except } from "hono/combine";

const app = new Hono();

// Outer onion middleware observes replaced c.res.status and appends header
app.use("*", async (c, next) => {
  await next();
  c.header("x-outer-status", String(c.res.status));
});

// 1. Body wrap + header & multi-Set-Cookie preservation + c.res = undefined clear + 404 override
app.use("/r1/*", async (c, next) => {
  await next();
  const mode = c.req.header("x-mode");
  if (mode === "wrap") {
    const body = await c.res.text();
    const hdrs = new Headers(c.res.headers);
    hdrs.set("x-wrapped", "yes");
    hdrs.set("content-type", "text/plain; charset=utf-8");
    c.res = new Response("W:" + body, { status: 201, headers: hdrs });
    c.header("x-after", "post");
  } else if (mode === "json-wrap") {
    const data = await c.res.json();
    c.res = new Response(JSON.stringify({ wrapped: data, v: 2 }), {
      status: 200,
      headers: { "content-type": "application/json; charset=UTF-8", "x-json-wrap": "1" },
    });
  } else if (mode === "clear") {
    c.res = undefined as any;
    c.res = new Response("CLEAN", { status: 202, headers: { "x-only": "clean", "content-type": "text/plain" } });
  } else if (c.res.status === 404) {
    c.res = new Response(JSON.stringify({ error: "custom_404" }), {
      status: 404,
      headers: { "content-type": "application/json" },
    });
  }
});

app.get("/r1/item", (c) => {
  c.header("x-orig", "kept");
  c.header("set-cookie", "a=1", { append: true });
  c.header("set-cookie", "b=2", { append: true });
  return c.json({ ok: true });
});

// 2. except() wrapping a c.res replacement middleware
app.use(
  "/r2/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    async (c, next) => {
      await next();
      const txt = await c.res.text();
      c.res = new Response(txt.toUpperCase(), { status: c.res.status, headers: { "content-type": "text/plain" } });
    },
  ),
);

app.get("/r2/echo", (c) => c.text("hello", 200, { "content-type": "text/plain; charset=UTF-8" }));

export default app;
`;
    writeFileSync(srcPath, src);
    try {
      const proc = Bun.spawnSync([bin, "build", srcPath, "--fail-on-fallback", "-o", outPath], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode).toBe(0);
      const compiled = readFileSync(outPath, "utf8");
      expect(compiled).not.toContain("__PyrisContext");
      expect(compiled).toContain("__pyris_set_res(");

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);
      const honoApp = honoMod.default;
      const pyrisApp = pyrisMod.default;

      const check = async (
        label: string,
        req: Request,
        hdrs: string[] = ["content-type", "x-outer-status", "x-orig", "x-wrapped", "x-after", "x-json-wrap", "x-only"],
      ) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        for (const h of hdrs) {
          expect(pRes.headers.get(h), `${label} header ${h}`).toBe(hRes.headers.get(h));
        }
        expect(pRes.headers.getSetCookie(), `${label} set-cookie`).toEqual(hRes.headers.getSetCookie());
        return pRes;
      };

      // 1. wrap: preserves x-orig & multi Set-Cookie, keeps new content-type, applies x-after & x-outer-status
      const rWrap = await check("r1 wrap", new Request("http://localhost/r1/item", { headers: { "x-mode": "wrap" } }));
      expect(rWrap.status).toBe(201);
      expect(rWrap.headers.get("x-orig")).toBe("kept");
      expect(rWrap.headers.get("x-wrapped")).toBe("yes");
      expect(rWrap.headers.get("x-after")).toBe("post");
      expect(rWrap.headers.get("x-outer-status")).toBe("201");
      expect(rWrap.headers.getSetCookie()).toEqual(["a=1", "b=2"]);

      // 2. HEAD wrap: empty body, status 201, headers preserved
      const rHead = await check("r1 HEAD wrap", new Request("http://localhost/r1/item", { method: "HEAD", headers: { "x-mode": "wrap" } }));
      expect(rHead.status).toBe(201);
      expect(rHead.headers.get("x-outer-status")).toBe("201");

      // 3. json-wrap: parses JSON and replaces body
      const rJson = await check("r1 json-wrap", new Request("http://localhost/r1/item", { headers: { "x-mode": "json-wrap" } }));
      expect(rJson.status).toBe(200);
      expect(rJson.headers.get("x-orig")).toBe("kept");
      expect(rJson.headers.get("x-json-wrap")).toBe("1");

      // 4. clear: c.res = undefined strips old headers & Set-Cookie
      const rClear = await check("r1 clear", new Request("http://localhost/r1/item", { headers: { "x-mode": "clear" } }));
      expect(rClear.status).toBe(202);
      expect(rClear.headers.get("x-orig")).toBeNull();
      expect(rClear.headers.get("x-only")).toBe("clean");
      expect(rClear.headers.getSetCookie()).toEqual([]);

      // 5. 404 override
      const r404 = await check("r1 404", new Request("http://localhost/r1/missing"));
      expect(r404.status).toBe(404);
      expect(r404.headers.get("content-type")).toBe("application/json");

      // 6. except() bypass vs active
      await check("r2 active", new Request("http://localhost/r2/echo"));
      await check("r2 bypass", new Request("http://localhost/r2/echo", { headers: { "x-bypass": "1" } }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("custom pre-next & post-next loop fusion (for, for..of, for..in, while, do..while + break/continue/return/async + except) matches Hono v5 with Zero-Context", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/custom-mw-loop-parity", import.meta.url).pathname;
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const src = `import { Hono } from "hono";
import { except } from "hono/combine";

async function lookupScore(tag: string): Promise<number> {
  return tag.length;
}

const app = new Hono<{ Variables: { role: string; score: number } }>();

// 1. Pre-next for..of (continue, early return, mutable let + break, pre->post let hoisting) + post-next for & for..of
app.use("/lp/*", async (c, next) => {
  const raw = c.req.header("x-tags") ?? "";
  let role = "guest";
  let seen = 0;
  for (const part of raw.split(",")) {
    const t = part.trim();
    if (!t) continue;
    if (t === "banned") {
      return c.json({ error: "banned" }, 403);
    }
    seen++;
    if (t === "admin") {
      role = "admin";
      break;
    }
  }
  c.set("role", role);
  await next();
  for (let i = 0; i < 2; i++) {
    c.header(\`x-loop-\${i}\`, \`\${role}:\${seen}\`);
  }
  const extra = { a: "1", b: "2" };
  for (const k in extra) {
    c.header(\`x-in-\${k}\`, extra[k as keyof typeof extra]);
  }
});

// 2. Pre-next classic for (async await) + while + do..while
app.use("/calc/*", async (c, next) => {
  const n = Number(c.req.header("x-n") ?? "3");
  let sum = 0;
  for (let i = 0; i < n; i++) {
    sum += await lookupScore(\`k\${i}\`);
  }
  let w = 0;
  while (w < 2) {
    sum += 1;
    w++;
  }
  let d = 0;
  do {
    sum += 10;
    d++;
  } while (d < 1);
  c.set("score", sum);
  await next();
});

// 3. except() wrapping a loop middleware
app.use(
  "/ex/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    async (c, next) => {
      const list = (c.req.header("x-deny") ?? "").split(",");
      for (const item of list) {
        if (item.trim() === "block") return c.text("blocked", 403);
      }
      await next();
      for (const h of ["x-a", "x-b"]) {
        c.header(h, "on");
      }
    },
  ),
);

app.get("/lp/me", (c) => c.json({ role: c.get("role") }));
app.get("/calc/sum", (c) => c.json({ score: c.get("score") }));
app.get("/ex/ping", (c) => c.text("pong"));

export default app;
`;
    writeFileSync(srcPath, src);
    try {
      const proc = Bun.spawnSync([bin, "build", srcPath, "--fail-on-fallback", "-o", outPath], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode).toBe(0);
      const compiled = readFileSync(outPath, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);
      const honoApp = honoMod.default;
      const pyrisApp = pyrisMod.default;

      const check = async (label: string, req: Request, hdrs: string[]) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        for (const h of hdrs) {
          expect(pRes.headers.get(h), `${label} header ${h}`).toBe(hRes.headers.get(h));
        }
      };

      const lpHdrs = ["x-loop-0", "x-loop-1", "x-in-a", "x-in-b"];
      await check("lp admin break", new Request("http://localhost/lp/me", { headers: { "x-tags": ", user, admin, extra" } }), lpHdrs);
      await check("lp banned early return", new Request("http://localhost/lp/me", { headers: { "x-tags": "ok, banned, admin" } }), lpHdrs);
      await check("lp guest", new Request("http://localhost/lp/me", { headers: { "x-tags": "a, b" } }), lpHdrs);
      await check("lp 404 post-loop", new Request("http://localhost/lp/missing", { headers: { "x-tags": "admin" } }), lpHdrs);

      await check("calc n=3", new Request("http://localhost/calc/sum", { headers: { "x-n": "3" } }), []);
      await check("calc n=0", new Request("http://localhost/calc/sum", { headers: { "x-n": "0" } }), []);

      const exHdrs = ["x-a", "x-b"];
      await check("ex active", new Request("http://localhost/ex/ping"), exHdrs);
      await check("ex blocked", new Request("http://localhost/ex/ping", { headers: { "x-deny": "ok,block" } }), exHdrs);
      await check("ex bypass", new Request("http://localhost/ex/ping", { headers: { "x-skip": "1", "x-deny": "block" } }), exHdrs);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("custom pre-next, post-next, and for..of destructuring bindings fuse with Zero-Context and match Hono v5", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/custom-mw-destruct-parity", import.meta.url).pathname;
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const src = `import { Hono } from "hono";
import { except } from "hono/combine";

type Env = { Variables: { summary: string; tags: string; score: number } };
const app = new Hono<Env>();

// 1. Pre-next object/array destructuring (renamed props, defaults, rest, hole, mutable let, pre->post hoist)
app.use("/d/*", async (c, next) => {
  const { pathname: p, search = "" } = new URL(c.req.url);
  let [first, second = "none", ...rest] = (c.req.header("x-pair") ?? "").split(":");
  const [, holeSecond = "empty"] = (c.req.header("x-hole") ?? "").split(",");
  if (first === "ban") return c.json({ blocked: true }, 403);
  if (first === "boost") second = second.toUpperCase();
  c.set("summary", \`\${p}|\${search}|\${first}|\${second}|\${rest.join("+")}|\${holeSecond}\`);
  await next();
  const { status, ok } = c.res;
  const [tagA, tagB = "tail"] = [String(status), ok ? "yes" : "no"];
  c.header("x-d-path", p);
  c.header("x-d-res", \`\${tagA}:\${tagB}\`);
});

// 2. for..of destructuring (array tuple + object pattern + default) in pre-next and post-next
app.use("/ld/*", async (c, next) => {
  let out = "";
  for (const [k, v] of c.req.raw.headers.entries()) {
    if (k.startsWith("x-tag-")) out += \`\${k}=\${v};\`;
  }
  let score = 0;
  const items = [{ pts: 2 }, { pts: 3, mult: 4 }];
  for (const { pts, mult = 1 } of items) {
    score += pts * mult;
  }
  c.set("tags", out);
  c.set("score", score);
  await next();
  for (const [hk, hv] of [["x-ld-a", "1"], ["x-ld-b", "2"]]) {
    c.header(hk, hv);
  }
});

// 3. except() wrapping a destructuring middleware with pre->post hoist
app.use(
  "/exd/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    async (c, next) => {
      const { host, pathname } = new URL(c.req.url);
      await next();
      c.header("x-exd", \`\${host}\${pathname}\`);
    },
  ),
);

app.get("/d/info", (c) => c.json({ summary: c.get("summary") }));
app.get("/ld/tags", (c) => c.json({ tags: c.get("tags"), score: c.get("score") }));
app.get("/exd/ping", (c) => c.text("pong"));

export default app;
`;
    writeFileSync(srcPath, src);
    try {
      const proc = Bun.spawnSync([bin, "build", srcPath, "--fail-on-fallback", "-o", outPath], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode).toBe(0);
      const compiled = readFileSync(outPath, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);
      const honoApp = honoMod.default;
      const pyrisApp = pyrisMod.default;

      const check = async (label: string, req: Request, hdrs: string[]) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        for (const h of hdrs) {
          expect(pRes.headers.get(h), `${label} header ${h}`).toBe(hRes.headers.get(h));
        }
      };

      const dHdrs = ["x-d-path", "x-d-res"];
      await check("d normal", new Request("http://localhost/d/info?q=1", { headers: { "x-pair": "a:b:c:d", "x-hole": "x,y" } }), dHdrs);
      await check("d defaults", new Request("http://localhost/d/info", { headers: { "x-pair": "only" } }), dHdrs);
      await check("d mutable boost", new Request("http://localhost/d/info", { headers: { "x-pair": "boost:hi" } }), dHdrs);
      await check("d blocked 403", new Request("http://localhost/d/info", { headers: { "x-pair": "ban:x" } }), dHdrs);
      await check("d 404 post", new Request("http://localhost/d/missing", { headers: { "x-pair": "ok:v" } }), dHdrs);

      const ldHdrs = ["x-ld-a", "x-ld-b"];
      await check("ld tags", new Request("http://localhost/ld/tags", { headers: { "x-tag-a": "1", "x-tag-b": "2" } }), ldHdrs);
      await check("ld 404", new Request("http://localhost/ld/missing", { headers: { "x-tag-z": "9" } }), ldHdrs);

      const exdHdrs = ["x-exd"];
      await check("exd active", new Request("http://localhost/exd/ping"), exdHdrs);
      await check("exd bypass", new Request("http://localhost/exd/ping", { headers: { "x-skip": "1" } }), exdHdrs);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("post-next c.res.headers.set/append/delete fuse under Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/custom-mw-res-headers-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { except } from "hono/combine";
const app = new Hono();

app.use("/rh/*", async (c, next) => {
  const mode = c.req.header("x-mode");
  const dyn = c.req.header("x-dyn");
  await next();
  c.res.headers.set("x-set", "ok");
  c.res.headers.set("x-dyn-out", dyn as any);
  c.res.headers.append("x-multi", "a");
  c.res.headers.append("x-multi", "b");
  c.res.headers.append("set-cookie", "s1=1; Path=/");
  c.res.headers.append("set-cookie", "s2=2; Path=/");
  if (mode === "keep") {
    c.res.headers.set("x-drop", "kept");
  } else {
    c.res.headers.delete("x-drop");
  }
  for (const k of ["x-l1", "x-l2"]) {
    c.res.headers.set(k, "loop");
  }
  if (mode === "replace") {
    c.res = new Response("replaced", { status: 201, headers: { "x-drop": "gone" } });
    c.res.headers.delete("x-drop");
    c.res.headers.set("x-after-replace", "yes");
  }
});

app.use(
  "/rhx/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    async (c, next) => {
      await next();
      c.res.headers.set("x-ex-rh", "applied");
      c.res.headers.delete("x-secret");
    },
  ),
);

app.get("/rh/basic", (c) => {
  c.header("x-drop", "secret");
  return c.text("hello");
});
app.get("/rh/redir", (c) => c.redirect("/dest", 302));
app.get("/rh/newres", () => new Response("raw", { status: 202, headers: { "x-drop": "gone", "x-keep": "yes" } }));
app.get("/rhx/ping", (c) => {
  c.header("x-secret", "hide-me");
  return c.text("pong");
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request, hdrs: string[]) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        for (const h of hdrs) {
          expect(pRes.headers.get(h), `${label} header ${h}`).toBe(hRes.headers.get(h));
        }
        expect(pRes.headers.getSetCookie(), `${label} set-cookie`).toEqual(hRes.headers.getSetCookie());
      };

      const rhHdrs = ["x-set", "x-dyn-out", "x-multi", "x-drop", "x-keep", "x-l1", "x-l2", "x-after-replace", "location"];
      await check("rh basic default", new Request("http://localhost/rh/basic"), rhHdrs);
      await check("rh basic dyn+keep", new Request("http://localhost/rh/basic", { headers: { "x-mode": "keep", "x-dyn": "val" } }), rhHdrs);
      await check("rh replace", new Request("http://localhost/rh/basic", { headers: { "x-mode": "replace" } }), rhHdrs);
      await check("rh redir", new Request("http://localhost/rh/redir"), rhHdrs);
      await check("rh newres", new Request("http://localhost/rh/newres"), rhHdrs);
      await check("rh 404", new Request("http://localhost/rh/missing"), rhHdrs);

      const rhxHdrs = ["x-ex-rh", "x-secret"];
      await check("rhx active", new Request("http://localhost/rhx/ping"), rhxHdrs);
      await check("rhx bypass", new Request("http://localhost/rhx/ping", { headers: { "x-skip": "1" } }), rhxHdrs);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("c.var destructuring and static bracket access fuse under Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/c-var-destruct-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { except } from "hono/combine";

type Vars = {
  user: string;
  role?: string;
  "x-tenant": string;
  profile?: { name?: string };
  local?: string;
};
const app = new Hono<{ Variables: Vars }>();

app.use("/cv/*", async (c, next) => {
  c.set("user", c.req.header("x-user") ?? "anon");
  if (c.req.header("x-admin") === "1") c.set("role", "admin");
  c.set("x-tenant", c.req.header("x-tenant") ?? "default");
  if (c.req.header("x-prof") === "1") c.set("profile", { name: "Ada" });
  await next();
});

app.use(
  "/cv/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    async (c, next) => {
      const { user, role = "guest", "x-tenant": tenant } = c.var;
      const bracketTenant = c.var["x-tenant"];
      if (user === "blocked") return c.json({ blocked: true, tenant: bracketTenant }, 403);
      await next();
      const { user: postUser, role: postRole = "none" } = c.var;
      c.header("x-cv-mw", \`\${user}:\${role}:\${tenant}|\${postUser}:\${postRole}\`);
    },
  ),
);

app.get("/cv/me", (c) => {
  c.set("local", "L1");
  const { user, role = "guest", "x-tenant": tenant, profile: { name = "nobody" } = {}, local } = c.var;
  let { user: mutUser } = c.var;
  if (role === "admin") {
    const { "x-tenant": liftedTenant } = c.var;
    mutUser = \`\${mutUser}@\${liftedTenant}\`;
  }
  return c.json({ user, mutUser, role, tenant, bracket: c.var["x-tenant"], name, local });
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(pRes.headers.get("x-cv-mw"), `${label} x-cv-mw`).toBe(hRes.headers.get("x-cv-mw"));
      };

      await check("cv default", new Request("http://localhost/cv/me"));
      await check(
        "cv admin+profile",
        new Request("http://localhost/cv/me", {
          headers: { "x-user": "alice", "x-admin": "1", "x-tenant": "acme", "x-prof": "1" },
        }),
      );
      await check(
        "cv blocked",
        new Request("http://localhost/cv/me", { headers: { "x-user": "blocked", "x-tenant": "t1" } }),
      );
      await check(
        "cv bypass",
        new Request("http://localhost/cv/me", { headers: { "x-user": "bob", "x-skip": "1" } }),
      );
      await check(
        "cv 404",
        new Request("http://localhost/cv/missing", { headers: { "x-user": "carol", "x-tenant": "t2" } }),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Response.redirect, Response.error, and preamble Response.json/new Response fuse under Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/web-resp-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";

const app = new Hono<{ Variables: { user: string } }>();

app.use("/auth/*", async (c, next) => {
  const u = c.req.header("x-user");
  if (!u) {
    return Response.redirect("https://example.com/login", 302);
  }
  c.set("user", u);
  await next();
});

app.get("/r-default", () => Response.redirect("https://example.com/default"));
app.get("/r-301", () => Response.redirect("https://example.com/moved", 301));
app.get("/r-param/:id", (c) => {
  const id = c.req.param("id");
  const mode = c.req.query("mode") || "view";
  if (mode === "deny") {
    return Response.redirect("https://example.com/denied", 303);
  }
  return Response.redirect(\`https://example.com/items/\${id}/\${mode}\`, 307);
});
app.get("/auth/home", (c) => {
  const user = c.get("user");
  return Response.redirect(\`https://example.com/u/\${user}\`, 308);
});
app.get("/r-error", () => Response.error());
app.get("/preamble-json/:id", (c) => {
  const id = c.req.param("id");
  return Response.json({ id, ok: true }, { status: 201 });
});
app.get("/preamble-new/:id", (c) => {
  const id = c.req.param("id");
  return new Response(\`raw:\${id}\`, { status: 202, headers: { "x-raw": "yes" } });
});
app.notFound(() => Response.redirect("https://example.com/404", 302));

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.type, `${label} type`).toBe(hRes.type);
        expect(pRes.headers.get("location"), `${label} location`).toBe(hRes.headers.get("location"));
        expect(pRes.headers.get("x-raw"), `${label} x-raw`).toBe(hRes.headers.get("x-raw"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("r-default GET", new Request("http://localhost/r-default"));
      await check("r-default HEAD", new Request("http://localhost/r-default", { method: "HEAD" }));
      await check("r-301", new Request("http://localhost/r-301"));
      await check("r-param default", new Request("http://localhost/r-param/42"));
      await check("r-param deny", new Request("http://localhost/r-param/42?mode=deny"));
      await check("auth guard redirect", new Request("http://localhost/auth/home"));
      await check(
        "auth ok redirect",
        new Request("http://localhost/auth/home", { headers: { "x-user": "alice" } }),
      );
      await check("r-error", new Request("http://localhost/r-error"));
      await check("preamble-json", new Request("http://localhost/preamble-json/99"));
      await check("preamble-new", new Request("http://localhost/preamble-new/77"));
      await check("notFound redirect", new Request("http://localhost/does-not-exist"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("route-handler loops (for, for..of, for..in, while, do..while) with early return/throw fuse under Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/loop-ret-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { role: string } }>();

app.use("/loop/*", poweredBy());
app.use("/loop/*", async (c, next) => {
  c.set("role", c.req.header("x-role") ?? "guest");
  await next();
});

app.post("/loop/validate", async (c) => {
  const items = await c.req.json();
  let sum = 0;
  for (const item of items) {
    if (item.skip) continue;
    if (item.stop) break;
    if (item.val < 0) return c.json({ error: "neg", at: item.name }, 400);
    sum += item.val;
  }
  return c.json({ sum, role: c.var.role });
});

app.get("/loop/find/:target", (c) => {
  const target = c.req.param("target");
  const list = ["alpha", "beta", "gamma"];
  for (let i = 0; i < list.length; i++) {
    if (list[i] === target) {
      c.header("x-hit", String(i));
      return c.json({ found: i, item: list[i] });
    }
  }
  return c.text("missing", 404);
});

app.post("/loop/keys", async (c) => {
  const payload = await c.req.json();
  let count = 0;
  for (const k in payload) {
    if (k === "forbidden") return c.text("denied", 403);
    count++;
  }
  return c.json({ count });
});

app.get("/loop/while/:n", (c) => {
  const n = Number(c.req.param("n"));
  let i = 0;
  while (i < n) {
    if (i === 3) return c.text("hit-3");
    i++;
  }
  let j = 0;
  do {
    if (j === 1 && n === 2) return c.json({ matched: "two" });
    j++;
  } while (j < n);
  return c.text("done:" + n);
});

app.get("/loop/nested/:x/:y", (c) => {
  const tx = Number(c.req.param("x"));
  const ty = Number(c.req.param("y"));
  for (let i = 0; i < 3; i++) {
    for (let j = 0; j < 3; j++) {
      if (i === tx && j === ty) {
        return c.json({ x: i, y: j, role: c.var.role });
      }
    }
  }
  return c.text("oob", 404);
});

app.post("/loop/direct", async (c) => {
  const items = await c.req.json();
  for (const x of items) {
    if (x.boom) throw new HTTPException(418, { message: "teapot" });
    if (!x.ok) continue;
    return c.json({ first: x.id });
  }
  return c.text("none", 404);
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        expect(pRes.headers.get("x-hit"), `${label} x-hit`).toBe(hRes.headers.get("x-hit"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      const postJson = (path: string, body: unknown, headers: Record<string, string> = {}) =>
        new Request(`http://localhost${path}`, {
          method: "POST",
          headers: { "content-type": "application/json", ...headers },
          body: JSON.stringify(body),
        });

      await check(
        "validate ok + skip + stop",
        postJson(
          "/loop/validate",
          [
            { name: "a", val: 10 },
            { name: "b", val: -5, skip: true },
            { name: "c", val: 5 },
            { name: "d", val: 100, stop: true },
            { name: "e", val: -1 },
          ],
          { "x-role": "admin" },
        ),
      );
      await check(
        "validate neg early return",
        postJson("/loop/validate", [
          { name: "a", val: 1 },
          { name: "bad", val: -2 },
        ]),
      );
      await check("find hit", new Request("http://localhost/loop/find/beta"));
      await check("find hit HEAD", new Request("http://localhost/loop/find/beta", { method: "HEAD" }));
      await check("find miss", new Request("http://localhost/loop/find/zzz"));
      await check("keys ok", postJson("/loop/keys", { a: 1, b: 2 }));
      await check("keys forbidden", postJson("/loop/keys", { a: 1, forbidden: true }));
      await check("while hit-3", new Request("http://localhost/loop/while/5"));
      await check("do-while match 2", new Request("http://localhost/loop/while/2"));
      await check("while done 1", new Request("http://localhost/loop/while/1"));
      await check(
        "nested hit",
        new Request("http://localhost/loop/nested/1/2", { headers: { "x-role": "ops" } }),
      );
      await check("nested miss", new Request("http://localhost/loop/nested/9/9"));
      await check(
        "direct first ok",
        postJson("/loop/direct", [
          { id: 1, ok: false },
          { id: 2, ok: true },
          { id: 3, ok: true },
        ]),
      );
      await check("direct throw 418", postJson("/loop/direct", [{ id: 1, boom: true }]));
      await check("direct none", postJson("/loop/direct", [{ id: 1, ok: false }]));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 55: non-terminal switch with early return/throw and break/fall-through stays Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/cycle55-nonterm-switch", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { role: string } }>();
app.use("*", poweredBy({ serverName: "Pyris-Switch" }));
app.use("*", async (c, next) => {
  c.set("role", c.req.header("x-role") ?? "guest");
  await next();
});

app.get("/sw/route/:kind", (c) => {
  const kind = c.req.param("kind");
  let tag = "init";
  switch (kind) {
    case "err":
      c.header("x-hit", "err");
      return c.text("bad", 400);
    case "boom":
      throw new HTTPException(418, { message: "teapot" });
    case "a":
    case "b":
      tag = "ab";
      break;
    case "guard": {
      const role = c.get("role");
      if (role !== "admin") return c.text("denied", 403);
      tag = "admin-ok";
      break;
    }
    default:
      tag = "other";
      break;
  }
  return c.json({ kind, tag, role: c.get("role") });
});

app.post("/sw/loop", async (c) => {
  const ops = await c.req.json();
  let sum = 0;
  for (const op of ops) {
    switch (op.type) {
      case "add":
        sum += op.n;
        break;
      case "fail":
        c.header("x-hit", "fail");
        return c.json({ error: op.reason, sum }, 422);
      case "abort":
        throw new HTTPException(409, { message: "conflict" });
      default:
        break;
    }
  }
  return c.json({ sum });
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        expect(pRes.headers.get("x-hit"), `${label} x-hit`).toBe(hRes.headers.get("x-hit"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      const postJson = (path: string, body: unknown) =>
        new Request(`http://localhost${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });

      await check("sw err", new Request("http://localhost/sw/route/err"));
      await check("sw err HEAD", new Request("http://localhost/sw/route/err", { method: "HEAD" }));
      await check("sw boom throw 418", new Request("http://localhost/sw/route/boom"));
      await check("sw fallthrough a", new Request("http://localhost/sw/route/a"));
      await check("sw fallthrough b", new Request("http://localhost/sw/route/b"));
      await check("sw guard denied", new Request("http://localhost/sw/route/guard"));
      await check(
        "sw guard admin",
        new Request("http://localhost/sw/route/guard", { headers: { "x-role": "admin" } }),
      );
      await check("sw default", new Request("http://localhost/sw/route/unknown"));

      await check(
        "sw-in-loop sum",
        postJson("/sw/loop", [{ type: "add", n: 3 }, { type: "noop" }, { type: "add", n: 7 }]),
      );
      await check(
        "sw-in-loop fail",
        postJson("/sw/loop", [{ type: "add", n: 4 }, { type: "fail", reason: "bad-op" }]),
      );
      await check(
        "sw-in-loop abort",
        postJson("/sw/loop", [{ type: "add", n: 1 }, { type: "abort" }]),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses non-terminal if/else-if/else with mixed early return/throw and fall-through mutations Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/cycle57-nonterm-if-branch", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { role: string } }>();
app.use("*", poweredBy());
app.use("*", async (c, next) => {
  c.set("role", c.req.header("x-role") ?? "guest");
  await next();
});

// 1) if (cond) { c.header + return } else { mutate }
app.get("/if-else-mutate", (c) => {
  let msg = "init";
  const flag = c.req.query("flag");
  if (flag === "bad") {
    c.header("x-hit", "blocked");
    return c.text("blocked", 403);
  } else {
    msg = "allowed:" + (flag ?? "none") + ":" + c.var.role;
  }
  return c.text(msg);
});

// 2) if (cond) { mutate } else { return }
app.get("/if-mutate-else-ret", (c) => {
  let out = "none";
  const mode = c.req.query("mode");
  if (mode === "ok") {
    out = "ok:" + c.var.role;
  } else if (mode === "boom") {
    throw new HTTPException(418, { message: "teapot" });
  } else {
    c.header("x-hit", "denied");
    return c.text("denied", 400);
  }
  return c.text(out);
});

// 3) nested non-terminal if without else containing inner early return + mutation
app.get("/nested-if", (c) => {
  let out = "default";
  const outer = c.req.query("outer");
  if (outer) {
    const inner = c.req.query("inner");
    if (inner === "stop") {
      return c.text("stopped:" + outer, 202);
    }
    out = "kept:" + outer + ":" + (inner ?? "none");
  }
  return c.text(out);
});

// 4) loop with non-terminal if/else-if/else (early return + continue + mutate)
app.post("/loop-if-else", async (c) => {
  const items = (await c.req.json()) as Array<{ k: string; v?: number }>;
  let sum = 0;
  for (const it of items) {
    if (it.k === "abort") {
      c.header("x-hit", "aborted");
      return c.json({ aborted: true, sum }, 422);
    } else if (it.k === "skip") {
      continue;
    } else {
      sum += it.v ?? 0;
    }
  }
  return c.json({ aborted: false, sum });
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        expect(pRes.headers.get("x-hit"), `${label} x-hit`).toBe(hRes.headers.get("x-hit"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      const postJson = (path: string, body: unknown) =>
        new Request(`http://localhost${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });

      await check("if-else blocked", new Request("http://localhost/if-else-mutate?flag=bad"));
      await check("if-else blocked HEAD", new Request("http://localhost/if-else-mutate?flag=bad", { method: "HEAD" }));
      await check("if-else allowed", new Request("http://localhost/if-else-mutate?flag=yes", { headers: { "x-role": "admin" } }));
      await check("if-else default", new Request("http://localhost/if-else-mutate"));

      await check("if-mutate ok", new Request("http://localhost/if-mutate-else-ret?mode=ok", { headers: { "x-role": "ops" } }));
      await check("if-mutate boom", new Request("http://localhost/if-mutate-else-ret?mode=boom"));
      await check("if-mutate denied", new Request("http://localhost/if-mutate-else-ret?mode=other"));

      await check("nested-if skip", new Request("http://localhost/nested-if"));
      await check("nested-if stop", new Request("http://localhost/nested-if?outer=x&inner=stop"));
      await check("nested-if keep", new Request("http://localhost/nested-if?outer=x&inner=go"));

      await check(
        "loop-if-else sum",
        postJson("/loop-if-else", [{ k: "add", v: 5 }, { k: "skip", v: 99 }, { k: "add", v: 7 }]),
      );
      await check(
        "loop-if-else abort",
        postJson("/loop-if-else", [{ k: "add", v: 3 }, { k: "abort" }, { k: "add", v: 10 }]),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses try/catch/finally (terminal, non-terminal, throw-in-try, finally-return, loop-nested) Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/cycle58-try-finally", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { role: string } }>();
app.use("*", poweredBy());
app.use("*", async (c, next) => {
  c.set("role", c.req.header("x-role") ?? "guest");
  await next();
});
app.onError((err, c) =>
  c.text(
    err instanceof HTTPException ? "onError:" + err.status + ":" + err.message : "onError:500",
    err instanceof HTTPException ? err.status : 500,
  ),
);

let finallyCount = 0;

// 1) Terminal try/catch/finally with early return in try, catch return, and finally side effect
app.get("/try-catch-finally", (c) => {
  let stage = "start";
  try {
    const raw = c.req.query("json") ?? "";
    if (!raw) return c.json({ ok: false, reason: "empty", role: c.var.role }, 400);
    const parsed = JSON.parse(raw);
    stage = "parsed";
    return c.json({ ok: true, parsed, stage, role: c.var.role });
  } catch (e) {
    return c.json({ ok: false, stage, caught: true }, 422);
  } finally {
    finallyCount += 1;
  }
});

// 2) Non-terminal try/finally (no catch) with early return and fall-through mutation
app.get("/try-only-finally", (c) => {
  let log = "";
  try {
    const mode = c.req.query("mode");
    if (mode === "fast") return c.text("fast:" + c.var.role);
    log = "normal";
  } finally {
    log += ":done";
  }
  return c.text(log + ":" + c.var.role);
});

// 3) Throw HTTPException inside try must be caught by catch (and optionally rethrown to onError)
app.get("/try-throw-catch", (c) => {
  const mode = c.req.query("mode") ?? "ok";
  try {
    if (mode === "catch" || mode === "rethrow") {
      throw new HTTPException(403, { message: "denied" });
    }
    return c.text("ok:" + mode);
  } catch (e) {
    if (mode === "rethrow") throw e;
    if (e instanceof HTTPException) {
      return c.text("caught-http:" + e.status + ":" + e.message, 418);
    }
    return c.text("caught-other", 500);
  } finally {
    void 0;
  }
});

// 4) finally return overrides try return
app.get("/finally-override", (c) => {
  try {
    return c.text("from-try");
  } finally {
    return c.text("from-finally:" + c.var.role, 201);
  }
});

// 5) Loop-nested try/catch/finally with continue, break, and early return
app.post("/loop-try-finally", async (c) => {
  const items = (await c.req.json()) as string[];
  const ok: number[] = [];
  let finRuns = 0;
  for (const raw of items) {
    try {
      if (raw === "STOP") break;
      const v = JSON.parse(raw);
      if (v && typeof v === "object" && v.abort) {
        return c.json({ aborted: true, ok, finRuns }, 422);
      }
      ok.push(Number(v));
    } catch {
      continue;
    } finally {
      finRuns += 1;
    }
  }
  return c.json({ aborted: false, ok, finRuns });
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      const postJson = (path: string, body: unknown) =>
        new Request(`http://localhost${path}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });

      await check("try-catch-finally empty", new Request("http://localhost/try-catch-finally"));
      await check("try-catch-finally empty HEAD", new Request("http://localhost/try-catch-finally", { method: "HEAD" }));
      await check("try-catch-finally valid", new Request("http://localhost/try-catch-finally?json=%7B%22a%22%3A1%7D", { headers: { "x-role": "admin" } }));
      await check("try-catch-finally invalid", new Request("http://localhost/try-catch-finally?json=%7Bbad"));

      await check("try-only-finally fast", new Request("http://localhost/try-only-finally?mode=fast", { headers: { "x-role": "ops" } }));
      await check("try-only-finally normal", new Request("http://localhost/try-only-finally?mode=norm", { headers: { "x-role": "ops" } }));

      await check("try-throw-catch ok", new Request("http://localhost/try-throw-catch"));
      await check("try-throw-catch caught", new Request("http://localhost/try-throw-catch?mode=catch"));
      await check("try-throw-catch rethrow", new Request("http://localhost/try-throw-catch?mode=rethrow"));

      await check("finally-override", new Request("http://localhost/finally-override", { headers: { "x-role": "vip" } }));
      await check("finally-override HEAD", new Request("http://localhost/finally-override", { method: "HEAD" }));

      await check("loop-try-finally parse+skip+break", postJson("/loop-try-finally", ["1", "{bad", "2", "STOP", "9"]));
      await check("loop-try-finally abort", postJson("/loop-try-finally", ["5", "{\"abort\":true}", "8"]));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 59: multi-step app.onError with custom err param, function expr, and TDZ-safe throw fusion under static header middlewares", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/cycle59-onerror-steps", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.use("/api/*", async (c, next) => {
  c.header("x-api", "v1");
  await next();
});

app.onError((e, c) => {
  if (e instanceof HTTPException) {
    return c.json({ error: e.message, status: e.status }, e.status);
  }
  const fmt = c.req.query("fmt") ?? "text";
  if (fmt === "json") {
    return c.json({ error: e.message, kind: "generic" }, 500);
  }
  return c.text(\`err:\${e.message}\`, 500);
});

app.get("/api/http-exc", (c) => {
  if (c.req.query("ok") === "1") {
    return c.text("ok");
  }
  throw new HTTPException(403, { message: "denied" });
});

app.get("/api/rethrow-err", (c) => {
  try {
    throw new HTTPException(418, { message: "teapot" });
  } catch (err) {
    if (c.req.query("wrap") === "1") {
      return c.text("caught");
    }
    throw err;
  }
});

app.get("/api/plain-err", () => {
  throw new Error("boom");
});

app.get("/plain-no-api", () => {
  throw new HTTPException(400, { message: "bad-req" });
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");
      expect(compiled).not.toContain("const err = err");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("content-type")?.split(";")[0], `${label} content-type`).toBe(
          hRes.headers.get("content-type")?.split(";")[0],
        );
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        expect(pRes.headers.get("x-api"), `${label} x-api`).toBe(hRes.headers.get("x-api"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("http-exc ok", new Request("http://localhost/api/http-exc?ok=1"));
      await check("http-exc throw", new Request("http://localhost/api/http-exc"));
      await check("http-exc throw HEAD", new Request("http://localhost/api/http-exc", { method: "HEAD" }));
      await check("rethrow-err wrap", new Request("http://localhost/api/rethrow-err?wrap=1"));
      await check("rethrow-err throw (TDZ-safe)", new Request("http://localhost/api/rethrow-err"));
      await check("rethrow-err HEAD", new Request("http://localhost/api/rethrow-err", { method: "HEAD" }));
      await check("plain-err text", new Request("http://localhost/api/plain-err"));
      await check("plain-err json", new Request("http://localhost/api/plain-err?fmt=json"));
      await check("plain-no-api", new Request("http://localhost/plain-no-api"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses non-terminal, terminal, and nested block scopes { ... } Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, rmSync, writeFileSync, readFileSync } = await import("node:fs");
    const dir = new URL("./dist/cycle61-block-scope", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { role: string } }>();
app.use("*", poweredBy());
app.use("*", async (c, next) => {
  c.set("role", c.req.header("x-role") ?? "guest");
  await next();
});
app.onError((err, c) => {
  if (err instanceof HTTPException) {
    return c.json({ err: err.message, status: err.status }, err.status);
  }
  return c.text(\`boom:\${err.message}\`, 500);
});

// 1. Non-terminal block scope with lexical shadowing, outer let mutation, empty block & early return/throw
app.get("/scoped/:id", (c) => {
  let acc = c.req.param("id");
  const outer = "keep";
  {}
  {
    const outer = "shadowed";
    const mode = c.req.query("mode") ?? "ok";
    if (mode === "early") {
      return c.json({ outer, acc, role: c.get("role") }, 201);
    }
    if (mode === "deny") {
      throw new HTTPException(403, { message: \`denied:\${outer}\` });
    }
    acc = \`\${acc}:\${outer}\`;
  }
  return c.json({ outer, acc, role: c.get("role") });
});

// 2. Terminal block scope where all paths terminate
app.get("/terminal", (c) => {
  const flag = c.req.query("flag");
  {
    const prefix = "term";
    if (flag === "a") {
      return c.html(\`<p>\${prefix}:a</p>\`);
    }
    return c.json({ prefix, flag: flag ?? null });
  }
});

// 3. Block scope nested inside loop and try/catch
app.get("/nested", (c) => {
  const target = Number(c.req.query("n") ?? "0");
  let sum = 0;
  for (let i = 1; i <= 5; i++) {
    {
      const step = i * 10;
      if (i === 2) continue;
      if (i === target) {
        return c.json({ hit: step, sum });
      }
      sum += step;
    }
  }
  try {
    {
      const bad = c.req.query("boom");
      if (bad) throw new Error(\`inner:\${bad}\`);
      return c.json({ sum, ok: true });
    }
  } catch (e) {
    return c.json({ caught: (e as Error).message, sum }, 422);
  }
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("content-type")?.split(";")[0], `${label} content-type`).toBe(
          hRes.headers.get("content-type")?.split(";")[0],
        );
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("scoped ok", new Request("http://localhost/scoped/42", { headers: { "x-role": "admin" } }));
      await check("scoped early", new Request("http://localhost/scoped/42?mode=early", { headers: { "x-role": "ops" } }));
      await check("scoped early HEAD", new Request("http://localhost/scoped/42?mode=early", { method: "HEAD" }));
      await check("scoped deny HTTPException", new Request("http://localhost/scoped/42?mode=deny"));
      await check("terminal a", new Request("http://localhost/terminal?flag=a"));
      await check("terminal default", new Request("http://localhost/terminal"));
      await check("nested loop hit", new Request("http://localhost/nested?n=4"));
      await check("nested try ok", new Request("http://localhost/nested"));
      await check("nested try caught", new Request("http://localhost/nested?boom=bad"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses labeled loops and labeled blocks (break/continue label + early return/throw) Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, rmSync, writeFileSync, readFileSync } = await import("node:fs");
    const dir = new URL("./dist/cycle62-labeled-stmt", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { tag: string } }>();
app.use("*", poweredBy());
app.use("*", async (c, next) => {
  c.set("tag", c.req.header("x-tag") ?? "none");
  await next();
});
app.onError((err, c) => {
  if (err instanceof HTTPException) {
    return c.json({ err: err.message, status: err.status }, err.status);
  }
  return c.text(\`err:\${err.message}\`, 500);
});

// 1. Labeled nested loops with break outer, continue outer, early return & throw HTTPException
app.get("/matrix", (c) => {
  const stopAt = Number(c.req.query("stop") ?? "0");
  const hitAt = Number(c.req.query("hit") ?? "0");
  const denyAt = Number(c.req.query("deny") ?? "0");
  const visited: string[] = [];
  outer: for (let r = 1; r <= 3; r++) {
    for (let col = 1; col <= 3; col++) {
      const code = r * 10 + col;
      if (code === 12) continue outer;
      if (code === stopAt) break outer;
      if (code === hitAt) {
        return c.json({ hit: code, visited, tag: c.get("tag") }, 201);
      }
      if (code === denyAt) {
        throw new HTTPException(403, { message: \`blocked:\${code}\` });
      }
      visited.push(\`\${r}-\${col}\`);
    }
  }
  return c.json({ visited, tag: c.get("tag") });
});

// 2. Non-returning labeled loop (fast-path lift) + labeled block with break label
app.get("/labeled-block", (c) => {
  const mode = c.req.query("mode") ?? "run";
  let result = "init";
  let count = 0;
  scan: for (let i = 0; i < 3; i++) {
    for (let j = 0; j < 3; j++) {
      count++;
      if (i === 1 && j === 1) break scan;
    }
  }
  block: {
    if (mode === "skip") {
      result = "skipped";
      break block;
    }
    if (mode === "early") {
      return c.json({ mode, count, tag: c.get("tag") });
    }
    result = \`done:\${mode}\`;
  }
  return c.json({ result, count, tag: c.get("tag") });
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("content-type")?.split(";")[0], `${label} content-type`).toBe(
          hRes.headers.get("content-type")?.split(";")[0],
        );
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("matrix full (continue outer)", new Request("http://localhost/matrix", { headers: { "x-tag": "t1" } }));
      await check("matrix break outer", new Request("http://localhost/matrix?stop=22"));
      await check("matrix early return", new Request("http://localhost/matrix?hit=23", { headers: { "x-tag": "t2" } }));
      await check("matrix early return HEAD", new Request("http://localhost/matrix?hit=23", { method: "HEAD" }));
      await check("matrix deny HTTPException", new Request("http://localhost/matrix?deny=31"));
      await check("labeled-block normal", new Request("http://localhost/labeled-block?mode=ok", { headers: { "x-tag": "t3" } }));
      await check("labeled-block break", new Request("http://localhost/labeled-block?mode=skip"));
      await check("labeled-block early", new Request("http://localhost/labeled-block?mode=early"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Zero-Context AOT fuses non-returning switch, block { ... }, and try/catch/finally with c.header/c.status/c.set matching hono@5.0.0", async () => {
    const { mkdirSync, rmSync, writeFileSync, readFileSync } = await import("node:fs");
    const dir = new URL("./dist/cycle63-nonterm-ctx", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { role: string; blk: string } }>();
app.use("*", poweredBy());

// 1. Non-returning switch mutating c.header (set & append), c.status, c.set
app.get("/switch-ctx/:mode", (c) => {
  const mode = c.req.param("mode");
  c.header("X-Mode", "base");
  c.set("role", "guest");
  switch (mode) {
    case "a":
    case "b":
      c.header("X-Mode", \`ab:\${mode}\`);
      c.header("X-Tag", "ab", { append: true });
      c.status(201);
      c.set("role", "member");
      break;
    case "c": {
      const label = c.req.query("l") ?? "default-c";
      c.header("X-Mode", label);
      c.header("X-Tag", "c-tag", { append: true });
      c.status(202);
      c.set("role", "admin");
      break;
    }
    default:
      c.header("X-Mode", "other");
      break;
  }
  return c.json({ mode, role: c.get("role") });
});

// 2. Non-returning lexical block { ... } mutating c.header, c.status, c.set
app.get("/block-ctx", (c) => {
  const outer = "keep";
  {
    const outer = c.req.query("tag") ?? "none";
    c.header("X-Block", outer);
    c.status(201);
    c.set("blk", \`b:\${outer}\`);
  }
  return c.json({ outer, blk: c.get("blk") });
});

// 3. Non-returning try/catch/finally mutating c.header & c.status
app.get("/try-ctx", (c) => {
  const raw = c.req.query("raw") ?? "";
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(raw);
    c.header("X-Parsed", "1");
    c.status(201);
  } catch {
    c.header("X-Parsed", "0");
    c.status(206);
  } finally {
    c.header("X-Finally", "yes");
  }
  return c.json({ parsed });
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("content-type")?.split(";")[0], `${label} content-type`).toBe(
          hRes.headers.get("content-type")?.split(";")[0],
        );
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        for (const h of ["x-mode", "x-tag", "x-block", "x-parsed", "x-finally"]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("switch case a (fallthrough)", new Request("http://localhost/switch-ctx/a"));
      await check("switch case b (fallthrough)", new Request("http://localhost/switch-ctx/b"));
      await check("switch case c (block)", new Request("http://localhost/switch-ctx/c?l=custom"));
      await check("switch case c HEAD", new Request("http://localhost/switch-ctx/c?l=custom", { method: "HEAD" }));
      await check("switch default", new Request("http://localhost/switch-ctx/z"));
      await check("block-ctx", new Request("http://localhost/block-ctx?tag=alpha"));
      await check("try-ctx ok", new Request('http://localhost/try-ctx?raw={"n":42}'));
      await check("try-ctx catch", new Request("http://localhost/try-ctx?raw=not-json"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("custom pre/post-next middleware setCookie and deleteCookie fuse to Zero-Context and match Hono v5", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/cycle65-mw-cookie", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";

const app = new Hono();
app.use("*", poweredBy());

app.use("/pre/*", async (c, next) => {
  const tag = c.req.header("x-tag") ?? "anon";
  setCookie(c, "mw_static", "v1", { httpOnly: true, path: "/" });
  setCookie(c, "mw_dyn", tag, { sameSite: "Lax" });
  deleteCookie(c, "mw_old", { path: "/" });
  await next();
});
app.get("/pre/ok", (c) => {
  setCookie(c, "route_c", "r1");
  return c.text("pre-ok");
});

app.use("/post/*", async (c, next) => {
  const existing = getCookie(c, "sid");
  await next();
  if (!existing) {
    setCookie(c, "sid", c.req.header("x-user") ?? "guest", { httpOnly: true, sameSite: "Strict" });
  } else {
    setCookie(c, "seen", existing, { path: "/" });
  }
  if (c.req.header("x-logout") === "1") {
    deleteCookie(c, "sid", { path: "/" });
  }
});
app.get("/post/ok", (c) => {
  setCookie(c, "inner", "i1");
  return c.text("post-ok");
});

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");
      expect(compiled).not.toContain("hono/cookie");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("content-type")?.split(";")[0], `${label} content-type`).toBe(
          hRes.headers.get("content-type")?.split(";")[0],
        );
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(hRes.headers.get("x-powered-by"));
        expect(pRes.headers.getSetCookie(), `${label} set-cookie`).toEqual(hRes.headers.getSetCookie());
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("pre default", new Request("http://localhost/pre/ok"));
      await check(
        "pre custom tag",
        new Request("http://localhost/pre/ok", { headers: { "x-tag": "a b/c" } }),
      );
      await check("pre HEAD", new Request("http://localhost/pre/ok", { method: "HEAD" }));
      await check("post new session", new Request("http://localhost/post/ok", { headers: { "x-user": "alice" } }));
      await check(
        "post existing cookie",
        new Request("http://localhost/post/ok", { headers: { cookie: "sid=s123" } }),
      );
      await check(
        "post logout delete",
        new Request("http://localhost/post/ok", { headers: { cookie: "sid=s123", "x-logout": "1" } }),
      );
      await check("post HEAD", new Request("http://localhost/post/ok", { method: "HEAD" }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("custom pre-next conditional c.header, setCookie, and deleteCookie (if/switch/try/loop) fuse to Zero-Context and match Hono v5", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/cycle66-pre-cond-hdr", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/compiled.mjs`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { setCookie, deleteCookie } from "hono/cookie";

const app = new Hono();
app.use("*", poweredBy());

app.use("/chain/*", async (c, next) => {
  c.header("x-base", "mw1");
  c.header("x-override", "mw1-init");
  await next();
});
app.use("/chain/*", async (c, next) => {
  if (c.req.header("x-debug") === "1") {
    c.header("x-override", "mw2-debug");
    c.header("x-trace", c.req.header("x-id") ?? "auto");
    setCookie(c, "dbg", c.req.header("x-id") ?? "1", { httpOnly: true, path: "/" });
  } else if (c.req.header("x-clear") === "1") {
    deleteCookie(c, "dbg", { path: "/" });
  }
  await next();
});
app.get("/chain/ok", (c) => {
  setCookie(c, "route_c", "r1");
  return c.text("chain-ok");
});

app.use("/ctrl/*", async (c, next) => {
  c.header("x-mode", "default");
  switch (c.req.header("x-tier")) {
    case "pro":
      c.header("x-mode", "pro");
      break;
    case "ent":
      c.header("x-mode", "enterprise");
      break;
  }
  try {
    const obj = JSON.parse(c.req.header("x-json") ?? "{}");
    if (obj.tag) {
      c.header("x-json-tag", String(obj.tag));
    }
  } catch {
    c.header("x-json-tag", "invalid");
  }
  const steps = ["s1", "s2", "s3"];
  for (const s of steps) {
    c.header("x-last", s);
  }
  await next();
});
app.get("/ctrl/ok", (c) => c.text("ctrl-ok"));

export default app;
`,
      );

      const proc = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(proc.exitCode, `stderr:\n${proc.stderr.toString()}\nstdout:\n${proc.stdout.toString()}`).toBe(0);
      const compiled = readFileSync(out, "utf8");
      expect(compiled).not.toContain("__PyrisContext");
      expect(compiled).not.toContain("hono/cookie");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of [
          "x-powered-by",
          "x-base",
          "x-override",
          "x-trace",
          "x-mode",
          "x-json-tag",
          "x-last",
        ]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(pRes.headers.getSetCookie(), `${label} set-cookie`).toEqual(hRes.headers.getSetCookie());
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("chain default (no override)", new Request("http://localhost/chain/ok"));
      await check(
        "chain debug override + setCookie order",
        new Request("http://localhost/chain/ok", { headers: { "x-debug": "1", "x-id": "t42" } }),
      );
      await check(
        "chain clear deleteCookie order",
        new Request("http://localhost/chain/ok", { headers: { "x-clear": "1" } }),
      );
      await check(
        "chain HEAD",
        new Request("http://localhost/chain/ok", { method: "HEAD", headers: { "x-debug": "1" } }),
      );
      await check("chain 404", new Request("http://localhost/chain/missing", { headers: { "x-debug": "1" } }));
      await check("ctrl default", new Request("http://localhost/ctrl/ok"));
      await check(
        "ctrl pro + valid json",
        new Request("http://localhost/ctrl/ok", { headers: { "x-tier": "pro", "x-json": '{"tag":"v9"}' } }),
      );
      await check(
        "ctrl ent + invalid json",
        new Request("http://localhost/ctrl/ok", { headers: { "x-tier": "ent", "x-json": "{bad" } }),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("route-handler loops and labeled blocks mutating c.header, c.status, c.set, setCookie, and deleteCookie fuse to Zero-Context and match Hono v5", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/cycle67-route-loop-ctx", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `
import { Hono } from "hono";
import { setCookie, deleteCookie } from "hono/cookie";
import { poweredBy } from "hono/powered-by";

const app = new Hono<{ Variables: { lastTag?: string; total?: number } }>();
app.use("*", poweredBy());

app.get("/loop-all", (c) => {
  c.header("X-Last", "init");
  setCookie(c, "pre", "0", { path: "/" });
  const raw = c.req.query("tags");
  const tags = raw ? raw.split(",") : [];
  for (const t of tags) {
    if (t === "skip") continue;
    c.header("X-Tag", t, { append: true });
    c.header("X-Last", t);
    setCookie(c, "tag", t, { path: "/" });
    if (t === "created") c.status(201);
    c.set("lastTag", t);
  }
  if (c.req.query("del") === "1") {
    deleteCookie(c, "old", { path: "/" });
  }
  return c.json({ last: c.get("lastTag") ?? "none" });
});

app.get("/while-do", (c) => {
  const n = Number(c.req.query("n") ?? "2");
  let i = 0;
  let sum = 0;
  while (i < n) {
    c.header("X-Step", String(i), { append: true });
    sum += i;
    i++;
  }
  do {
    c.header("X-Final", String(sum));
    c.set("total", sum);
  } while (false);
  return c.json({ total: c.get("total") });
});

app.get("/labeled-blk", (c) => {
  c.header("X-Blk", "init");
  blk: {
    c.header("X-Blk", "step1");
    if (c.req.query("stop") === "1") break blk;
    c.header("X-Blk", "step2");
    c.status(202);
  }
  return c.text("blk-ok");
});

app.get("/labeled-loop", (c) => {
  outer: for (let i = 0; i < 3; i++) {
    for (let j = 0; j < 2; j++) {
      c.header("X-Pair", i + "-" + j, { append: true });
      if (i === 1 && j === 0) break outer;
    }
  }
  return c.text("pairs-ok");
});

export default app;
`,
      );

      const buildRes = Bun.spawnSync(
        [bin, "build", entry, "-o", out, "--fail-on-fallback"],
        { stdout: "pipe", stderr: "pipe" },
      );
      expect(
        buildRes.exitCode,
        `pyris build failed:\n${buildRes.stderr.toString()}\n${buildRes.stdout.toString()}`,
      ).toBe(0);
      const code = readFileSync(out, "utf-8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/cookie");

      const pyrisMod = await import(`${out}?t=${Date.now()}`);
      const pyrisApp = pyrisMod.default;
      const honoMod = await import(`${entry}?t=${Date.now()}`);
      const honoApp = honoMod.default;

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of [
          "x-powered-by",
          "x-tag",
          "x-last",
          "x-step",
          "x-final",
          "x-blk",
          "x-pair",
        ]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(pRes.headers.getSetCookie(), `${label} set-cookie`).toEqual(
          hRes.headers.getSetCookie(),
        );
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("loop-all empty (0 iterations)", new Request("http://localhost/loop-all"));
      await check(
        "loop-all multi + skip + created + del",
        new Request("http://localhost/loop-all?tags=a,skip,created,b&del=1"),
      );
      await check(
        "loop-all HEAD",
        new Request("http://localhost/loop-all?tags=x,y", { method: "HEAD" }),
      );
      await check("while-do n=0", new Request("http://localhost/while-do?n=0"));
      await check("while-do n=3", new Request("http://localhost/while-do?n=3"));
      await check("labeled-blk stop=1", new Request("http://localhost/labeled-blk?stop=1"));
      await check("labeled-blk full", new Request("http://localhost/labeled-blk"));
      await check("labeled-loop break outer", new Request("http://localhost/labeled-loop"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("c.req.routeIndex across routes, pre/post-next middlewares, multi-handler, same-path fallthrough, and 404 fuses Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/cycle69-route-index", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.compiled.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { routePath } from "hono/route";
const app = new Hono();
app.use("*", async (c, next) => {
  c.header("x-mw0-pre", String(c.req.routeIndex));
  await next();
  c.header("x-mw0-post", String(c.req.routeIndex));
});
app.use("/api/*", async (c, next) => {
  c.header("x-mw1-pre", String(c.req.routeIndex));
  await next();
  c.header("x-mw1-post", String(c.req.routeIndex));
});
app.get("/plain", (c) => c.json({ idx: c.req.routeIndex, rp: routePath(c, c.req.routeIndex) }));
app.get("/api/items/:id", (c) =>
  c.json({ id: c.req.param("id"), idx: c.req.routeIndex, rp: routePath(c, c.req.routeIndex) }),
);
app.get(
  "/multi",
  async (c, next) => {
    c.header("x-h1", String(c.req.routeIndex));
    await next();
  },
  (c) => c.json({ idx: c.req.routeIndex }),
);
app.get("/same", async (c, next) => {
  c.header("x-same0", String(c.req.routeIndex));
  await next();
});
app.get("/same", (c) => c.json({ idx: c.req.routeIndex }));
app.notFound((c) => c.json({ nfIdx: c.req.routeIndex }, 404));
export default app;
`,
      );
      const build = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stderr: "pipe",
        stdout: "pipe",
      });
      expect(build.exitCode, build.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/route");

      const pyrisMod = await import(`${out}?t=${Date.now()}`);
      const pyrisApp = pyrisMod.default;
      const honoMod = await import(`${entry}?t=${Date.now()}`);
      const honoApp = honoMod.default;

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of [
          "x-mw0-pre",
          "x-mw0-post",
          "x-mw1-pre",
          "x-mw1-post",
          "x-h1",
          "x-same0",
        ]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("plain", new Request("http://localhost/plain"));
      await check("plain HEAD", new Request("http://localhost/plain", { method: "HEAD" }));
      await check("api param", new Request("http://localhost/api/items/42"));
      await check("multi", new Request("http://localhost/multi"));
      await check("same fallthrough", new Request("http://localhost/same"));
      await check("404 root", new Request("http://localhost/missing"));
      await check("404 api", new Request("http://localhost/api/missing"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("setSignedCookie in custom pre/post-next middlewares, pre-next control flow, and route loops fuses Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/cycle70-signed-cookie", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.compiled.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { setSignedCookie, getSignedCookie } from "hono/cookie";

const SECRET = "pyris-c70-secret-key";
const app = new Hono<{ Variables: { sid: string } }>();
app.use("*", poweredBy());

app.use("/mw/*", async (c, next) => {
  const sid = (await getSignedCookie(c, SECRET, "sid")) || "anon";
  c.set("sid", sid);
  await setSignedCookie(c, "pre_s", sid, SECRET, { httpOnly: true, path: "/" });
  if (c.req.header("x-opt") === "1") {
    await setSignedCookie(c, "cond_s", "yes", SECRET, { sameSite: "Lax", path: "/" });
  }
  await next();
  await setSignedCookie(c, "post_s", c.req.header("x-tag") ?? "def", SECRET, { path: "/" });
  if (c.req.header("x-extra") === "1") {
    for (const k of ["a", "b"]) {
      await setSignedCookie(c, "post_loop", k, SECRET, { path: "/" });
    }
  }
});

app.get("/mw/hello", async (c) => {
  await setSignedCookie(c, "route_s", "r1", SECRET, { path: "/" });
  return c.json({ sid: c.get("sid") });
});

app.get("/loop", async (c) => {
  const items = (c.req.query("items") ?? "x,y").split(",");
  for (const it of items) {
    if (it === "skip") continue;
    await setSignedCookie(c, "item_s", it, SECRET, { httpOnly: true, path: "/" });
  }
  return c.text("loop-ok");
});

export default app;
`,
      );
      const build = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stderr: "pipe",
        stdout: "pipe",
      });
      expect(build.exitCode, build.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/cookie");

      const pyrisMod = await import(`${out}?t=${Date.now()}`);
      const pyrisApp = pyrisMod.default;
      const honoMod = await import(`${entry}?t=${Date.now()}`);
      const honoApp = honoMod.default;

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("x-powered-by"), `${label} x-powered-by`).toBe(
          hRes.headers.get("x-powered-by"),
        );
        expect(pRes.headers.getSetCookie(), `${label} set-cookie`).toEqual(
          hRes.headers.getSetCookie(),
        );
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        return pRes;
      };

      const first = await check("mw default", new Request("http://localhost/mw/hello"));
      const preCookie = first.headers.getSetCookie().find((s) => s.startsWith("pre_s="))!.split(";")[0];
      const sidCookie = preCookie.replace(/^pre_s=/, "sid=");

      await check(
        "mw with signed sid + cond + extra",
        new Request("http://localhost/mw/hello", {
          headers: { cookie: sidCookie, "x-opt": "1", "x-tag": "t1", "x-extra": "1" },
        }),
      );
      await check(
        "mw HEAD",
        new Request("http://localhost/mw/hello", {
          method: "HEAD",
          headers: { "x-opt": "1" },
        }),
      );
      await check("mw 404", new Request("http://localhost/mw/missing", { headers: { "x-opt": "1" } }));
      await check("loop default", new Request("http://localhost/loop"));
      await check("loop skip", new Request("http://localhost/loop?items=a,skip,b"));
      await check("loop HEAD", new Request("http://localhost/loop?items=z", { method: "HEAD" }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("c.finalized across pre/post-next middlewares, multi-handler routes, notFound, and hono/combine predicates fuses Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = new URL("./dist/cycle71-finalized", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.compiled.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { except } from "hono/combine";

const app = new Hono();

app.use("*", async (c, next) => {
  const pre = c.finalized;
  if (c.req.header("x-block") === "1") {
    return c.json({ blocked: true, fin: c.finalized }, 401);
  }
  await next();
  if (c.finalized) {
    c.header("x-fin-mw", \`\${pre}->\${c.finalized}\`);
  }
});

app.use(
  "/ok",
  except(
    (c) => c.finalized,
    async (c, next) => {
      await next();
      c.header("x-except-ran", String(c.finalized));
    },
  ),
);

app.get("/ok", (c) => {
  return c.json({ route: "ok", fin: c.finalized });
});

app.get(
  "/multi",
  async (c, next) => {
    const before = c.finalized;
    await next();
    c.header("x-multi-fin", \`\${before}->\${c.finalized}\`);
  },
  (c) => {
    return c.json({ route: "multi", fin: c.finalized });
  },
);

app.use("/res-clear", async (c, next) => {
  await next();
  const beforeClear = c.finalized;
  c.res = undefined;
  const afterClear = c.finalized;
  c.res = new Response(\`cleared:\${beforeClear}->\${afterClear}\`, { status: 200 });
});

app.get("/res-clear", (c) => {
  return c.text("orig");
});

app.get("/explicit-nf", (c) => {
  c.header("x-before-nf", String(c.finalized));
  return c.notFound();
});

app.notFound((c) => {
  return c.text(\`nf:\${c.finalized}\`, 404);
});

export default app;
`,
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stderr: "pipe",
        stdout: "pipe",
      });
      if (res.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${res.stdout.toString()}\n${res.stderr.toString()}`,
        );
      }

      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");

      const pyrisMod = await import(`${out}?t=${Date.now()}`);
      const pyrisApp = pyrisMod.default;
      const honoMod = await import(`${entry}?t=${Date.now()}`);
      const honoApp = honoMod.default;

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of ["x-fin-mw", "x-except-ran", "x-multi-fin", "x-before-nf"]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("ok", new Request("http://localhost/ok"));
      await check("ok HEAD", new Request("http://localhost/ok", { method: "HEAD" }));
      await check("blocked", new Request("http://localhost/ok", { headers: { "x-block": "1" } }));
      await check("multi", new Request("http://localhost/multi"));
      await check("res-clear", new Request("http://localhost/res-clear"));
      await check("explicit-nf", new Request("http://localhost/explicit-nf"));
      await check("missing 404", new Request("http://localhost/missing"));
      await check("missing HEAD", new Request("http://localhost/missing", { method: "HEAD" }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("c.error across app.onError, pre-next middlewares, routes, hono/combine predicates, and notFound fuses Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/c-error-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { except } from "hono/combine";
import { HTTPException } from "hono/http-exception";

const app = new Hono();

app.use("/ok", async (c, next) => {
  c.header("x-pre-err", String(c.error));
  if (c.req.header("x-guard") === "1") {
    return c.text("guard:" + String(c.error), 403);
  }
  await next();
});

app.use(
  "/ex/*",
  except(
    (c) => c.error !== undefined,
    async (c, next) => {
      await next();
      c.header("x-ex", "ran");
    },
  ),
);

app.onError((e, c) => {
  return c.text("oe:" + String(c.error === e) + ":" + (c.error?.message ?? "none"), 500);
});

app.notFound((c) => c.text("nf:" + String(c.error), 404));

app.get("/ok", (c) => c.text("ok:" + String(c.error)));
app.get("/ex/hit", (c) => c.text("ex:" + String(c.error)));
app.get("/boom", (c) => {
  throw new Error("kaboom");
});
app.get("/http-ex", (c) => {
  throw new HTTPException(418, { message: "teapot" });
});
app.get("/explicit-nf", (c) => c.notFound());

export default app;
`,
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stderr: "pipe",
        stdout: "pipe",
      });
      if (res.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${res.stdout.toString()}\n${res.stderr.toString()}`,
        );
      }

      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");

      const pyrisMod = await import(`${out}?t=${Date.now()}`);
      const pyrisApp = pyrisMod.default;
      const honoMod = await import(`${entry}?t=${Date.now()}`);
      const honoApp = honoMod.default;

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of ["x-pre-err", "x-ex"]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("ok", new Request("http://localhost/ok"));
      await check("ok HEAD", new Request("http://localhost/ok", { method: "HEAD" }));
      await check("guard", new Request("http://localhost/ok", { headers: { "x-guard": "1" } }));
      await check("except hit", new Request("http://localhost/ex/hit"));
      await check("boom", new Request("http://localhost/boom"));
      await check("http-ex", new Request("http://localhost/http-ex"));
      await check("explicit-nf", new Request("http://localhost/explicit-nf"));
      await check("missing 404", new Request("http://localhost/missing"));
      await check("missing HEAD", new Request("http://localhost/missing", { method: "HEAD" }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("custom app.notFound (with dynamic headers) fuses Zero-Context in middleware guards, hono/combine, hono/ssg, and routes with Hono v5 parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/custom-nf-mw-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });

    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { except } from "hono/combine";
import { disableSSG, onlySSG } from "hono/ssg";

const app = new Hono();

app.use("*", async (c, next) => {
  c.header("x-outer-pre", "1");
  await next();
  c.header("x-outer-post", String(c.res.status));
});

app.use("/secret/*", async (c, next) => {
  c.header("x-inner-static", "yes");
  c.header("x-inner-dyn", c.req.header("x-tag") ?? "none");
  if (c.req.header("x-key") !== "ok") {
    return c.notFound();
  }
  await next();
});

app.use("/comb/*", except((c) => c.req.header("x-bypass") === "1", async (c, next) => {
  if (c.req.header("x-hide") === "1") return c.notFound();
  await next();
}));

app.get("/secret/data", (c) => c.text("top-secret"));
app.get("/comb/item", (c) => c.text("visible"));
app.get("/no-ssg", disableSSG(), (c) => c.text("live"));
app.get("/only-ssg", onlySSG(), (c) => c.text("static"));
app.get("/route-nf", (c) => {
  c.header("x-route-pre", "r");
  return c.notFound();
});

app.notFound((c) => {
  c.header("x-nf-tag", "custom");
  c.header("x-nf-path", c.req.path);
  return c.json({ missing: c.req.path }, 404);
});

export default app;
`,
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stderr: "pipe",
        stdout: "pipe",
      });
      if (res.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${res.stdout.toString()}\n${res.stderr.toString()}`,
        );
      }

      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/ssg");
      expect(code).not.toContain("hono/combine");

      const pyrisMod = await import(`${out}?t=${Date.now()}`);
      const pyrisApp = pyrisMod.default;
      const honoMod = await import(`${entry}?t=${Date.now()}`);
      const honoApp = honoMod.default;

      const check = async (label: string, req: Request, env: Record<string, unknown> = {}) => {
        const pRes = await pyrisApp.fetch(req.clone(), env);
        const hRes = await honoApp.fetch(req.clone(), env);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of [
          "x-outer-pre",
          "x-outer-post",
          "x-inner-static",
          "x-inner-dyn",
          "x-route-pre",
          "x-nf-tag",
          "x-nf-path",
          "x-hono-disable-ssg",
        ]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("secret deny", new Request("http://localhost/secret/data", { headers: { "x-tag": "t1" } }));
      await check("secret deny HEAD", new Request("http://localhost/secret/data", { method: "HEAD", headers: { "x-tag": "t2" } }));
      await check("secret allow", new Request("http://localhost/secret/data", { headers: { "x-key": "ok", "x-tag": "t3" } }));
      await check("comb hide", new Request("http://localhost/comb/item", { headers: { "x-hide": "1" } }));
      await check("comb bypass", new Request("http://localhost/comb/item", { headers: { "x-hide": "1", "x-bypass": "1" } }));
      await check("no-ssg live", new Request("http://localhost/no-ssg"));
      await check("no-ssg build", new Request("http://localhost/no-ssg"), { HONO_SSG_CONTEXT: true });
      await check("only-ssg live", new Request("http://localhost/only-ssg"));
      await check("only-ssg build", new Request("http://localhost/only-ssg"), { HONO_SSG_CONTEXT: true });
      await check("route explicit nf", new Request("http://localhost/route-nf"));
      await check("route explicit nf HEAD", new Request("http://localhost/route-nf", { method: "HEAD" }));
      await check("missing 404", new Request("http://localhost/missing"));
      await check("missing HEAD", new Request("http://localhost/missing", { method: "HEAD" }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses hono/route helpers (routePath, baseRoutePath, basePath) Zero-Context in middlewares and except() predicates with live Hono parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/hono-route-mw-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { except } from "hono/combine";
import { routePath, baseRoutePath, basePath } from "hono/route";

const app = new Hono();

app.use("/api/*", async (c, next) => {
  if (c.req.header("x-deny") === "1") {
    return c.json({ denied: routePath(c), base: basePath(c), brp: baseRoutePath(c) }, 403);
  }
  c.header("x-mw-rp", routePath(c));
  c.header("x-mw-rp-idx", routePath(c, c.req.routeIndex));
  c.header("x-mw-brp", baseRoutePath(c));
  c.header("x-mw-bp", basePath(c));
  await next();
  c.header("x-post-rp", routePath(c));
});

app.get("/api/users/:id", (c) =>
  c.json({ id: c.req.param("id"), rp: routePath(c), bp: basePath(c), brp: baseRoutePath(c) })
);

const sub = new Hono().basePath("/v1");
sub.use("*", async (c, next) => {
  c.header("x-sub-rp", routePath(c));
  c.header("x-sub-brp", baseRoutePath(c));
  c.header("x-sub-bp", basePath(c));
  await next();
});
sub.get("/items/:slug", (c) =>
  c.json({ slug: c.req.param("slug"), rp: routePath(c), bp: basePath(c), brp: baseRoutePath(c) })
);
app.route("/shop", sub);

app.use(
  "/comb/*",
  except(
    (c) => routePath(c) === "/comb/*" && c.req.header("x-skip") === "1",
    async (c, next) => {
      if (c.req.header("x-block") === "1") {
        return c.text("blocked:" + routePath(c), 403);
      }
      await next();
      c.header("x-comb-rp", routePath(c));
    }
  )
);
app.get("/comb/ok", (c) => c.text("comb-ok"));

export default app;
`,
      );

      const res = Bun.spawnSync(
        [bin, "build", entry, "-o", out, "--fail-on-fallback"],
      );
      expect(res.exitCode, res.stderr.toString()).toBe(0);

      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/route");
      expect(code).not.toContain("hono/combine");

      const pyrisMod = await import(`${out}?t=${Date.now()}`);
      const pyrisApp = pyrisMod.default;
      const honoMod = await import(`${entry}?t=${Date.now()}`);
      const honoApp = honoMod.default;

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of [
          "x-mw-rp",
          "x-mw-rp-idx",
          "x-mw-brp",
          "x-mw-bp",
          "x-post-rp",
          "x-sub-rp",
          "x-sub-brp",
          "x-sub-bp",
          "x-comb-rp",
        ]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("api ok", new Request("http://localhost/api/users/42"));
      await check("api HEAD", new Request("http://localhost/api/users/42", { method: "HEAD" }));
      await check("api deny", new Request("http://localhost/api/users/42", { headers: { "x-deny": "1" } }));
      await check("api 404", new Request("http://localhost/api/missing"));
      await check("shop sub-app", new Request("http://localhost/shop/v1/items/widget"));
      await check("shop 404", new Request("http://localhost/shop/v1/missing"));
      await check("comb apply", new Request("http://localhost/comb/ok"));
      await check("comb block", new Request("http://localhost/comb/ok", { headers: { "x-block": "1" } }));
      await check("comb skip", new Request("http://localhost/comb/ok", { headers: { "x-skip": "1", "x-block": "1" } }));
      await check("comb 404 apply", new Request("http://localhost/comb/missing"));
      await check("comb 404 skip", new Request("http://localhost/comb/missing", { headers: { "x-skip": "1" } }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses c.req.valid() in custom middlewares and except() predicates after zValidator and hono/validator with live Hono parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/mw-valid-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { zValidator } from "@hono/zod-validator";
import { validator } from "hono/validator";
import { except } from "hono/combine";
import { z } from "zod";

const app = new Hono();

const itemSchema = z.object({
  name: z.string().min(1),
  role: z.string().default("user"),
  skipAudit: z.boolean().optional(),
});

const querySchema = z.object({
  tag: z.string().default("none"),
});

app.post(
  "/items",
  zValidator("json", itemSchema),
  zValidator("query", querySchema),
  async (c, next) => {
    const body = c.req.valid("json");
    const q = c.req.valid("query");
    if (body.role === "banned") {
      return c.json({ denied: body.name, tag: q.tag }, 403);
    }
    c.set("actor", \`\${body.name}:\${body.role}\`);
    c.header("x-pre-valid", \`\${body.name}@\${q.tag}\`);
    await next();
    c.header("x-post-valid", c.req.valid("json").name);
  },
  except(
    (c) => !!c.req.valid("json").skipAudit,
    async (c, next) => {
      await next();
      c.header("x-audit-valid", c.req.valid("json").role);
    },
  ),
  (c) => {
    const body = c.req.valid("json");
    const q = c.req.valid("query");
    return c.json({ ok: true, actor: c.get("actor"), name: body.name, tag: q.tag });
  },
);

app.get(
  "/search",
  validator("query", (value, c) => {
    const term = value["q"];
    if (!term || typeof term !== "string") {
      return c.text("missing q", 400);
    }
    return { term: term.toUpperCase() };
  }),
  async (c, next) => {
    const v = c.req.valid("query");
    if (v.term === "FORBIDDEN") {
      return c.text("nope", 403);
    }
    c.header("x-search-pre", v.term);
    await next();
    c.header("x-search-post", c.req.valid("query").term);
  },
  (c) => c.text(\`found:\${c.req.valid("query").term}\`),
);

export default app;
`,
      );

      const res = Bun.spawnSync(
        [bin, "build", entry, "-o", out, "--fail-on-fallback"],
      );
      expect(res.exitCode, res.stderr.toString()).toBe(0);

      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/combine");
      expect(code).not.toContain("hono/validator");

      const pyrisMod = await import(`${out}?t=${Date.now()}`);
      const pyrisApp = pyrisMod.default;
      const honoMod = await import(`${entry}?t=${Date.now()}`);
      const honoApp = honoMod.default;

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        for (const h of [
          "x-pre-valid",
          "x-post-valid",
          "x-audit-valid",
          "x-search-pre",
          "x-search-post",
        ]) {
          expect(pRes.headers.get(h), `${label} ${h}`).toBe(hRes.headers.get(h));
        }
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      const postJson = (url: string, body: unknown) =>
        new Request(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        });

      await check("items ok + audit", postJson("http://localhost/items?tag=v1", { name: "alice", role: "admin" }));
      await check("items ok skipAudit", postJson("http://localhost/items?tag=v2", { name: "bob", skipAudit: true }));
      await check("items banned 403", postJson("http://localhost/items?tag=v3", { name: "eve", role: "banned" }));
      await check("items invalid 400", postJson("http://localhost/items", { name: "" }));
      await check("search ok", new Request("http://localhost/search?q=pyris"));
      await check("search HEAD", new Request("http://localhost/search?q=pyris", { method: "HEAD" }));
      await check("search forbidden 403", new Request("http://localhost/search?q=forbidden"));
      await check("search missing 400", new Request("http://localhost/search"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 78: HTTPException preserves preceding c.header/Set-Cookie and omits spurious Content-Type across Zero-Context & fallback (Pyris === Hono v5)", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/http-exc-headers-parity", import.meta.url).pathname;
    const zcEntry = `${dir}/zc.ts`;
    const zcOut = `${dir}/zc.out.js`;
    const fbEntry = `${dir}/fb.ts`;
    const fbOut = `${dir}/fb.out.js`;
    const PYRIS_BIN = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        zcEntry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";

const app = new Hono();

app.use("*", async (c, next) => {
  c.header("X-MW", "outer");
  await next();
});

app.use("/guarded/*", async (c, next) => {
  c.header("X-Guard-Static", "yes");
  c.header("X-Guard-Dyn", c.req.header("x-tag") ?? "none");
  if (c.req.header("x-deny") === "1") {
    throw new HTTPException(403, { message: "guard-denied" });
  }
  await next();
});

app.get("/guarded/ok", (c) => c.text("ok"));

app.get("/static-hdr", (c) => {
  c.header("X-Pre", "yes");
  throw new HTTPException(403, { message: "denied" });
});

app.get("/dyn-hdr", (c) => {
  c.header("X-Pre-Dyn", c.req.query("v") ?? "none");
  throw new HTTPException(403, { message: "denied-dyn" });
});

app.get("/explicit-ct", (c) => {
  c.header("Content-Type", "application/json");
  throw new HTTPException(422, { message: '{"err":1}' });
});

app.get("/early-cookies", (c) => {
  c.header("X-Pre", "early");
  c.header("Set-Cookie", "a=1", { append: true });
  c.header("Set-Cookie", "b=2", { append: true });
  if (c.req.query("fail") === "1") {
    throw new HTTPException(401, { message: "unauth" });
  }
  return c.text("ok");
});

app.get("/branch-switch", (c) => {
  const mode = c.req.query("mode") ?? "ok";
  c.header("X-Base", mode);
  switch (mode) {
    case "a":
      c.header("X-Case", "A");
      throw new HTTPException(403, { message: "case-a" });
    case "b":
      c.header("X-Case", "B");
      return c.text("ok-b");
    default:
      c.header("X-Case", "DEF");
      throw new HTTPException(400, { message: "bad-mode" });
  }
});

app.get("/if-else-throw", (c) => {
  c.header("X-Top", "1");
  if (c.req.query("flag") === "1") {
    c.header("X-Branch", "then");
    throw new HTTPException(409, { message: "conflict" });
  } else {
    c.header("X-Branch", "else");
    throw new HTTPException(418, { message: "teapot" });
  }
});

app.get("/loop-throw", (c) => {
  c.header("X-Loop", "yes");
  const limit = Number(c.req.query("n") ?? "3");
  for (let i = 0; i < limit; i++) {
    if (i === 1) {
      c.header("X-Hit", String(i));
      throw new HTTPException(429, { message: "rate-limit" });
    }
  }
  return c.text("done");
});

export default app;
`
      );

      writeFileSync(
        fbEntry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";

const app = new Hono();

app.get("/custom-res", (c) => {
  c.header("X-Pre", "yes");
  c.header("X-Same", "from-ctx");
  c.header("Content-Type", "application/custom");
  throw new HTTPException(403, {
    res: new Response("custom-body", {
      status: 403,
      headers: { "X-Same": "from-exc", "X-Only-Exc": "1" },
    }),
  });
});

app.get("/rethrow", (c) => {
  c.header("X-Pre", "yes");
  try {
    if (c.req.query("fail") === "1") {
      throw new HTTPException(403, { message: "rethrown" });
    }
    return c.text("ok");
  } catch (e) {
    if (e instanceof HTTPException) throw e;
    return c.text("other", 500);
  }
});

export default app;
`
      );

      const zcBuild = Bun.spawnSync(
        [PYRIS_BIN, "build", zcEntry, "-o", zcOut, "--fail-on-fallback"],
        { stdout: "pipe", stderr: "pipe" }
      );
      expect(zcBuild.exitCode, zcBuild.stderr.toString()).toBe(0);
      const zcCode = readFileSync(zcOut, "utf8");
      expect(zcCode).not.toContain("__PyrisContext");

      const fbBuild = Bun.spawnSync([PYRIS_BIN, "build", fbEntry, "-o", fbOut], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(fbBuild.exitCode, fbBuild.stderr.toString()).toBe(0);

      const { default: zcPyris } = await import(`${zcOut}?t=${Date.now()}`);
      const { default: zcHono } = await import(`${zcEntry}?t=${Date.now()}`);
      const { default: fbPyris } = await import(`${fbOut}?t=${Date.now()}`);
      const { default: fbHono } = await import(`${fbEntry}?t=${Date.now()}`);

      const sortedHeaders = (res: Response) =>
        [...res.headers.entries()].sort((a, b) =>
          a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
        );

      const check = async (
        pyrisApp: { fetch: (r: Request) => Promise<Response> | Response },
        honoApp: { fetch: (r: Request) => Promise<Response> | Response },
        label: string,
        req: Request
      ) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(sortedHeaders(pRes), `${label} headers`).toEqual(sortedHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check(zcPyris, zcHono, "static-hdr", new Request("http://localhost/static-hdr"));
      await check(zcPyris, zcHono, "static-hdr HEAD", new Request("http://localhost/static-hdr", { method: "HEAD" }));
      await check(zcPyris, zcHono, "dyn-hdr", new Request("http://localhost/dyn-hdr?v=42"));
      await check(zcPyris, zcHono, "explicit-ct", new Request("http://localhost/explicit-ct"));
      await check(zcPyris, zcHono, "early-cookies fail", new Request("http://localhost/early-cookies?fail=1"));
      await check(zcPyris, zcHono, "early-cookies ok", new Request("http://localhost/early-cookies"));
      await check(zcPyris, zcHono, "guarded deny", new Request("http://localhost/guarded/ok", { headers: { "x-deny": "1", "x-tag": "t1" } }));
      await check(zcPyris, zcHono, "guarded ok", new Request("http://localhost/guarded/ok", { headers: { "x-tag": "t2" } }));
      await check(zcPyris, zcHono, "switch case a", new Request("http://localhost/branch-switch?mode=a"));
      await check(zcPyris, zcHono, "switch case b", new Request("http://localhost/branch-switch?mode=b"));
      await check(zcPyris, zcHono, "switch default", new Request("http://localhost/branch-switch?mode=z"));
      await check(zcPyris, zcHono, "if-else then", new Request("http://localhost/if-else-throw?flag=1"));
      await check(zcPyris, zcHono, "if-else else", new Request("http://localhost/if-else-throw?flag=0"));
      await check(zcPyris, zcHono, "loop throw", new Request("http://localhost/loop-throw?n=3"));
      await check(zcPyris, zcHono, "loop done", new Request("http://localhost/loop-throw?n=1"));

      await check(fbPyris, fbHono, "fb custom-res", new Request("http://localhost/custom-res"));
      await check(fbPyris, fbHono, "fb rethrow fail", new Request("http://localhost/rethrow?fail=1"));
      await check(fbPyris, fbHono, "fb rethrow ok", new Request("http://localhost/rethrow"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 79: HTTPException({ res: new Response(...) | Response.json(...) }) fuses Zero-Context with import pruning across routes, guards & except() (Pyris === Hono v5)", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/http-exc-res-fusion", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";

const app = new Hono();

app.use("*", poweredBy());

app.use("/guarded/*", async (c, next) => {
  c.header("X-Guard-Pre", "1");
  c.header("X-Same", "from-guard");
  if (!c.req.header("x-key")) {
    throw new HTTPException(403, {
      res: Response.json(
        { error: "forbidden", path: c.req.path },
        { status: 400, headers: { "X-Same": "from-res", "X-Err": "mw" } }
      ),
    });
  }
  await next();
});

app.use(
  "/except/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    async (c, next) => {
      if (!c.req.header("x-token")) {
        throw new HTTPException(401, {
          res: Response.json(
            { error: "unauthorized", path: c.req.path },
            { status: 400, headers: { "X-Err": "except" } }
          ),
        });
      }
      await next();
    }
  )
);

app.get("/guarded/data", (c) => c.text("ok"));
app.get("/except/data", (c) => c.text("ok", 200, { "content-type": "text/plain; charset=UTF-8" }));

app.get("/json-res", (c) => {
  c.header("X-Pre", "1");
  c.header("X-Same", "from-ctx");
  c.header("Content-Type", "text/plain");
  c.header("Set-Cookie", "a=1", { append: true });
  throw new HTTPException(401, {
    res: Response.json(
      { error: "unauth", who: c.req.query("who") ?? "anon" },
      { status: 403, headers: { "X-Same": "from-res", "Set-Cookie": "b=2" } }
    ),
  });
});

app.get("/raw-res", (c) => {
  c.header("X-Pre", "1");
  c.header("Content-Type", "application/custom");
  throw new HTTPException(403, {
    res: new Response("raw:" + (c.req.query("m") ?? "x"), {
      status: 400,
      headers: { "X-Raw": "yes" },
    }),
  });
});

app.get("/empty-res", (c) => {
  c.header("X-Pre", "1");
  throw new HTTPException(405, { res: new Response() });
});

app.get("/dyn-override", (c) => {
  c.header("X-Same", c.req.query("v") ?? "dyn");
  c.header("X-Keep", c.req.query("k") ?? "keep");
  throw new HTTPException(422, {
    res: new Response("bad", { status: 400, headers: { "X-Same": "static-res" } }),
  });
});

export default app;
`
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/http-exception");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const sortedHeaders = (r: Response) =>
        [...r.headers.entries()].sort((a, b) =>
          a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
        );

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(sortedHeaders(pRes), `${label} headers`).toEqual(sortedHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("guarded deny", new Request("http://localhost/guarded/data"));
      await check("guarded deny HEAD", new Request("http://localhost/guarded/data", { method: "HEAD" }));
      await check("guarded allow", new Request("http://localhost/guarded/data", { headers: { "x-key": "ok" } }));
      await check("except deny", new Request("http://localhost/except/data"));
      await check("except deny HEAD", new Request("http://localhost/except/data", { method: "HEAD" }));
      await check("except bypass", new Request("http://localhost/except/data", { headers: { "x-bypass": "1" } }));
      await check("except allow", new Request("http://localhost/except/data", { headers: { "x-token": "ok" } }));
      await check("json-res", new Request("http://localhost/json-res?who=alice"));
      await check("json-res HEAD", new Request("http://localhost/json-res?who=alice", { method: "HEAD" }));
      await check("raw-res", new Request("http://localhost/raw-res?m=hi"));
      await check("empty-res", new Request("http://localhost/empty-res"));
      await check("dyn-override", new Request("http://localhost/dyn-override?v=old&k=stay"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 81: Zero-Context HTTPException dynamic res.headers, dynamic status, and custom guard local headers", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/http-exc-dyn-fusion", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.use("/guarded/*", async (c, next) => {
  const retry = c.req.header("x-retry") ?? "60";
  if (c.req.header("x-limit") === "1") {
    throw new HTTPException(429, {
      res: Response.json(
        { error: "rate-limited", path: c.req.path },
        { status: 400, headers: { "Retry-After": retry, "X-Path": c.req.path, "X-Guard": "mw" } }
      ),
    });
  }
  await next();
});

app.get("/guarded/data", (c) => c.text("ok", 200, { "content-type": "text/plain; charset=UTF-8" }));

app.get("/dyn-json-hdrs", (c) => {
  c.header("X-Pre", "1");
  c.header("X-Same", "from-ctx");
  c.header("Set-Cookie", "a=1", { append: true });
  throw new HTTPException(429, {
    res: Response.json(
      { error: "rate" },
      {
        status: 400,
        headers: {
          "X-Same": c.req.query("same") ?? "from-res",
          "Retry-After": c.req.query("r") ?? "30",
          "Set-Cookie": "b=" + (c.req.query("b") ?? "2"),
        },
      }
    ),
  });
});

app.get("/dyn-raw-hdrs", (c) => {
  c.header("X-Pre", "1");
  c.header("X-Same", c.req.query("old") ?? "old");
  throw new HTTPException(403, {
    res: new Response("denied:" + (c.req.query("who") ?? "x"), {
      status: 400,
      headers: {
        "X-Same": c.req.query("new") ?? "new",
        "X-Static": "ok",
      },
    }),
  });
});

app.get("/dyn-status", (c) => {
  c.header("X-Pre", "1");
  const code = c.req.query("hard") === "1" ? 503 : 422;
  throw new HTTPException(code as any, {
    res: Response.json({ code }, { headers: { "X-Code": String(code) } }),
  });
});

app.get("/dyn-status-msg", (c) => {
  const code = c.req.query("c") === "404" ? 404 : 400;
  throw new HTTPException(code as any, { message: "err:" + code });
});

export default app;
`
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/http-exception");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const sortedHeaders = (r: Response) =>
        [...r.headers.entries()].sort((a, b) =>
          a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
        );

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(sortedHeaders(pRes), `${label} headers`).toEqual(sortedHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("guarded limit", new Request("http://localhost/guarded/data", { headers: { "x-limit": "1", "x-retry": "90" } }));
      await check("guarded limit HEAD", new Request("http://localhost/guarded/data", { method: "HEAD", headers: { "x-limit": "1", "x-retry": "90" } }));
      await check("guarded ok", new Request("http://localhost/guarded/data"));
      await check("dyn-json-hdrs", new Request("http://localhost/dyn-json-hdrs?same=win&r=45&b=9"));
      await check("dyn-json-hdrs HEAD", new Request("http://localhost/dyn-json-hdrs?same=win&r=45&b=9", { method: "HEAD" }));
      await check("dyn-raw-hdrs", new Request("http://localhost/dyn-raw-hdrs?old=a&new=b&who=bob"));
      await check("dyn-status 503", new Request("http://localhost/dyn-status?hard=1"));
      await check("dyn-status 422", new Request("http://localhost/dyn-status?hard=0"));
      await check("dyn-status HEAD", new Request("http://localhost/dyn-status?hard=1", { method: "HEAD" }));
      await check("dyn-status-msg 404", new Request("http://localhost/dyn-status-msg?c=404"));
      await check("dyn-status-msg 400", new Request("http://localhost/dyn-status-msg?c=other"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 82: Web Standards HeadersInit (tuple arrays, new Headers, dynamic status/headers) across Response, Response.json, HTTPException & c.text init", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/headers-init-fusion", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());

app.use("/guarded/*", async (c, next) => {
  const tag = c.req.header("x-tag") ?? "anon";
  if (c.req.header("x-deny") === "1") {
    throw new HTTPException(403, {
      res: new Response("denied:" + tag, {
        headers: new Headers({ "X-Guard": tag, "X-Static": "1" }),
      }),
    });
  }
  await next();
});

app.get("/guarded/ok", (c) => c.text("ok", 200, { "content-type": "text/plain; charset=UTF-8" }));

app.get("/tuple-res", (c) => {
  const code = c.req.query("code") === "202" ? 202 : 201;
  return new Response("ok", {
    status: code,
    headers: [
      ["X-One", "1"],
      ["X-Dyn", c.req.query("v") ?? "def"],
      ["X-Dup", "a"],
      ["X-Dup", "b"],
      ["Set-Cookie", "a=1"],
      ["Set-Cookie", "b=" + (c.req.query("b") ?? "2")],
      ["Set-Cookie", "c=3"],
    ],
  });
});

app.get("/new-headers", (c) => {
  return new Response("nh", {
    headers: new Headers({ "X-A": "1", "X-B": c.req.query("b") ?? "2" }),
  });
});

app.get("/empty-headers", () => {
  return new Response("empty", { headers: new Headers() });
});

app.get("/tuple-exc", (c) => {
  c.header("X-Pre", "1");
  c.header("Set-Cookie", "pre=0", { append: true });
  throw new HTTPException(429, {
    res: Response.json(
      { error: "rate" },
      {
        headers: [
          ["Retry-After", c.req.query("r") ?? "60"],
          ["Set-Cookie", "s=1"],
          ["Set-Cookie", "s2=" + (c.req.query("s") ?? "2")],
        ],
      }
    ),
  });
});

app.get("/text-init-tuple", (c) => {
  return c.text("init-tuple", {
    status: 201,
    headers: [
      ["X-Init", "yes"],
      ["X-Init", "two"],
      ["content-type", "text/plain; charset=UTF-8"],
    ],
  });
});

export default app;
`
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/http-exception");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const sortedHeaders = (r: Response) =>
        [...r.headers.entries()].sort((a, b) =>
          a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
        );

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(sortedHeaders(pRes), `${label} headers`).toEqual(sortedHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("guarded deny", new Request("http://localhost/guarded/ok", { headers: { "x-deny": "1", "x-tag": "t1" } }));
      await check("guarded deny HEAD", new Request("http://localhost/guarded/ok", { method: "HEAD", headers: { "x-deny": "1", "x-tag": "t1" } }));
      await check("guarded ok", new Request("http://localhost/guarded/ok"));
      await check("tuple-res 201", new Request("http://localhost/tuple-res?v=hi&b=9"));
      await check("tuple-res 202", new Request("http://localhost/tuple-res?code=202&v=hi&b=9"));
      await check("tuple-res HEAD", new Request("http://localhost/tuple-res?v=hi&b=9", { method: "HEAD" }));
      await check("new-headers", new Request("http://localhost/new-headers?b=val"));
      await check("empty-headers", new Request("http://localhost/empty-headers"));
      await check("tuple-exc", new Request("http://localhost/tuple-exc?r=45&s=7"));
      await check("tuple-exc HEAD", new Request("http://localhost/tuple-exc?r=45&s=7", { method: "HEAD" }));
      await check("text-init-tuple", new Request("http://localhost/text-init-tuple"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 83: HeaderRecord string[] array values in c.text/c.json/c.html/c.body/c.newResponse match Hono v5", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/header-record-array", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";

const app = new Hono();

app.get("/static-arr", (c) => {
  return c.text("ok", 200, {
    "X-One": "1",
    "Set-Cookie": ["a=1", "b=2"],
    "X-Multi": ["v1", "v2"],
  });
});

app.get("/dyn-arr", (c) => {
  const b = c.req.query("b") ?? "2";
  const m = c.req.query("m") ?? "v2";
  return c.json({ ok: true }, 201, {
    "Set-Cookie": ["a=1", "b=" + b],
    "X-Multi": ["v1", m],
  });
});

app.get("/override-pre", (c) => {
  c.header("Set-Cookie", "pre=0", { append: true });
  c.header("X-Multi", "old");
  c.header("X-Empty", "keep");
  return c.text("ok", 200, {
    "Set-Cookie": ["a=1", "b=2"],
    "X-Multi": ["v1", "v2"],
    "X-Empty": [],
  });
});

app.get("/override-dyn-pre", (c) => {
  const pre = c.req.query("pre") ?? "0";
  c.header("Set-Cookie", "pre=" + pre, { append: true });
  return c.html("<p>hi</p>", 200, {
    "Set-Cookie": ["h=1", "h=2"],
  });
});

app.get("/var-arr", (c) => {
  const b = c.req.query("b") ?? "2";
  const cookies = ["c=1", "b=" + b];
  return c.newResponse("raw", 200, {
    "Set-Cookie": cookies,
    "X-Mode": "var",
  });
});

app.get("/body-arr", (c) => {
  return c.body("bytes", 200, {
    "Set-Cookie": ["k=1", "k=2"],
    "X-Tags": ["t1", "t2", "t3"],
  });
});

export default app;
`
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const sortedHeaders = (r: Response) =>
        [...r.headers.entries()]
          .map(([k, v]): [string, string] => [
            k,
            k === "content-type" && v === "application/json; charset=UTF-8" ? "application/json" : v,
          ])
          .sort((a, b) =>
            a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
          );

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(sortedHeaders(pRes), `${label} headers`).toEqual(sortedHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("static-arr", new Request("http://localhost/static-arr"));
      await check("static-arr HEAD", new Request("http://localhost/static-arr", { method: "HEAD" }));
      await check("dyn-arr", new Request("http://localhost/dyn-arr?b=9&m=v9"));
      await check("dyn-arr HEAD", new Request("http://localhost/dyn-arr?b=9&m=v9", { method: "HEAD" }));
      await check("override-pre", new Request("http://localhost/override-pre"));
      await check("override-dyn-pre", new Request("http://localhost/override-dyn-pre?pre=7"));
      await check("var-arr", new Request("http://localhost/var-arr?b=5"));
      await check("body-arr", new Request("http://localhost/body-arr"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 85: fused dynamic c.redirect() with headers, setCookie, middlewares, and dynamic status matches Hono", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/redirect-dyn-fusion", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { setCookie } from "hono/cookie";

const app = new Hono();
app.use("*", poweredBy());
app.use("/sec/*", secureHeaders());
app.use("/cors/*", cors({ origin: "https://app.example", credentials: true }));
app.use("/rid/*", requestId());

app.use("/guard/*", async (c, next) => {
  c.header("X-Guard", "checked");
  if (!c.req.header("authorization")) {
    return c.redirect("/login?next=" + encodeURIComponent(c.req.path), 302);
  }
  await next();
});

app.get("/dyn/:id", (c) => {
  c.header("Location", "/stale-static");
  c.header("X-From", "handler");
  c.header("Set-Cookie", "a=1", { append: true });
  setCookie(c, "b", "2");
  return c.redirect("/items/" + c.req.param("id"), 307);
});

app.get("/dyn-override/:id", (c) => {
  c.header("Location", "/stale/" + c.req.param("id"));
  c.header("X-Tag", "v-" + c.req.param("id"));
  return c.redirect("/fresh/" + c.req.param("id"));
});

app.get("/dyn-status/:id", (c) => {
  const code = c.req.query("perm") === "1" ? 301 : 302;
  c.header("X-Mode", "dyn-status");
  return c.redirect("/target/" + c.req.param("id"), code);
});

app.get("/static-dyn-status", (c) => {
  const code = c.req.query("perm") === "1" ? 308 : 307;
  return c.redirect("/fixed", code);
});

app.get("/url-obj/:id", (c) => {
  return c.redirect(new URL("https://example.com/u/" + c.req.param("id")));
});

app.get("/sec/go/:id", (c) => c.redirect("/sec-dest/" + c.req.param("id")));
app.get("/cors/go/:id", (c) => c.redirect("/cors-dest/" + c.req.param("id"), 303));
app.get("/rid/go/:id", (c) => c.redirect("/rid-dest/" + c.req.param("id")));
app.get("/branch/:id", (c) => {
  if (c.req.query("v2") === "1") {
    return c.redirect("/v2/" + c.req.param("id"), 307);
  }
  return c.redirect("/v1/" + c.req.param("id"), 302);
});
app.get("/guard/secret", (c) => c.text("ok"));

export default app;
`
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const sortedHeaders = (r: Response) =>
        [...r.headers.entries()]
          .filter(([k]) => k !== "x-request-id")
          .sort((a, b) =>
            a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
          );

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(sortedHeaders(pRes), `${label} headers`).toEqual(sortedHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("dyn", new Request("http://localhost/dyn/42"));
      await check("dyn HEAD", new Request("http://localhost/dyn/42", { method: "HEAD" }));
      await check("dyn-override", new Request("http://localhost/dyn-override/99"));
      await check("dyn-status 301", new Request("http://localhost/dyn-status/7?perm=1"));
      await check("dyn-status 302", new Request("http://localhost/dyn-status/7"));
      await check("static-dyn-status", new Request("http://localhost/static-dyn-status?perm=1"));
      await check("url-obj", new Request("http://localhost/url-obj/abc"));
      await check("sec", new Request("http://localhost/sec/go/1"));
      await check(
        "cors",
        new Request("http://localhost/cors/go/2", {
          headers: { origin: "https://app.example" },
        })
      );
      await check("rid", new Request("http://localhost/rid/go/3"));
      const ridRes = await pyrisApp.fetch(new Request("http://localhost/rid/go/3"));
      expect(ridRes.headers.get("x-request-id")).toBeTruthy();
      await check("guard redir", new Request("http://localhost/guard/secret"));
      await check("branch v2", new Request("http://localhost/branch/11?v2=1"));
      await check("branch v1", new Request("http://localhost/branch/11"));
      await check(
        "guard pass",
        new Request("http://localhost/guard/secret", {
          headers: { authorization: "Bearer tok" },
        })
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 87: pre-next custom middleware c.header(..., { append: true/false }) fuses Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/pre-header-append-c87", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { except } from "hono/combine";
import { HTTPException } from "hono/http-exception";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());

// 1. Multiple static pre-next { append: true } + route append/override + 404 + HEAD
app.use("/a/*", async (c, next) => {
  c.header("Vary", "Accept-Encoding", { append: true });
  c.header("Vary", "Origin", { append: true });
  await next();
});
app.get("/a/plain", (c) => c.text("a-plain"));
app.get("/a/more", (c) => {
  c.header("Vary", "Cookie", { append: true });
  return c.text("a-more");
});
app.get("/a/reset", (c) => {
  c.header("Vary", "Only");
  return c.text("a-reset");
});

// 2. Outer static + inner dynamic { append: true } + early HTTPException guard + Set-Cookie append
app.use("/b/*", async (c, next) => {
  c.header("X-Tag", "outer");
  await next();
});
app.use("/b/*", async (c, next) => {
  c.header("X-Tag", c.req.header("x-in") ?? "none", { append: true });
  c.header("Set-Cookie", "s1=1; Path=/", { append: true });
  c.header("Set-Cookie", "s2=2; Path=/", { append: true });
  if (c.req.header("x-deny") === "1") {
    throw new HTTPException(401, { message: "denied" });
  }
  await next();
});
app.get("/b/item", (c) => c.text("b-item"));

// 3. Same-middleware static set -> { append: true } AND { append: false } reset
app.use("/c/*", async (c, next) => {
  c.header("X-Chain", "first");
  c.header("X-Chain", "second", { append: true });
  c.header("Vary", "A", { append: true });
  c.header("Vary", "Reset", { append: false });
  await next();
});
app.get("/c/item", (c) => c.text("c-item"));

// 4. except() + conditional pre-next if() { append: true } + unconditional { append: true }
app.use(
  "/d/*",
  except((c) => c.req.header("x-skip") === "1", async (c, next) => {
    if (c.req.header("x-extra") === "1") {
      c.header("Vary", "X-Extra", { append: true });
    }
    c.header("Vary", "Accept-Language", { append: true });
    await next();
  })
);
app.get("/d/item", (c) => c.text("d-item"));

export default app;
`
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/combine");
      expect(code).not.toContain("hono/http-exception");
      expect(code).not.toContain("hono/powered-by");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const normHeaders = (r: Response) => {
        const entries = [...r.headers.entries()]
          .filter(([k]) => k !== "content-type")
          .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
        const ct = (r.headers.get("content-type") ?? "text/plain")
          .toLowerCase()
          .replace(/;\s*charset=utf-8/i, "");
        return [...entries, ["content-type", ct]];
      };

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("a/plain", new Request("http://localhost/a/plain"));
      await check("a/plain HEAD", new Request("http://localhost/a/plain", { method: "HEAD" }));
      await check("a/more", new Request("http://localhost/a/more"));
      await check("a/reset", new Request("http://localhost/a/reset"));
      await check("a/404", new Request("http://localhost/a/missing"));
      await check("b/item", new Request("http://localhost/b/item", { headers: { "x-in": "inner" } }));
      await check("b/deny", new Request("http://localhost/b/item", { headers: { "x-in": "inner", "x-deny": "1" } }));
      await check("b/404", new Request("http://localhost/b/missing", { headers: { "x-in": "nf" } }));
      await check("c/item", new Request("http://localhost/c/item"));
      await check("d/item", new Request("http://localhost/d/item"));
      await check("d/extra", new Request("http://localhost/d/item", { headers: { "x-extra": "1" } }));
      await check("d/skip", new Request("http://localhost/d/item", { headers: { "x-skip": "1", "x-extra": "1" } }));
      await check("d/404", new Request("http://localhost/d/missing", { headers: { "x-extra": "1" } }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses top-level named const/function handlers, middlewares, official factories, and hono/combine inner identifiers into Zero-Context AOT", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./.tmp-named-bindings", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { cors } from "hono/cors";
import { poweredBy } from "hono/powered-by";
import { bearerAuth } from "hono/bearer-auth";
import { every, some, except } from "hono/combine";
import { createMiddleware } from "hono/factory";

const app = new Hono();

// 1. Named official middleware factory bindings
const brandMw = poweredBy({ serverName: "PyrisNamed" });
const apiCors = cors({ origin: "https://example.com" });
const tokenAuth = bearerAuth({ token: "secret-tok" });

// 2. Named custom middlewares (const arrow, createMiddleware, async function)
const addTrace = async (c: any, next: any) => {
  c.header("X-Trace", c.req.header("x-req-id") ?? "none");
  await next();
};
const addAudit = createMiddleware(async (c, next) => {
  await next();
  c.header("X-Audited", "1");
});
async function requireAdmin(c: any, next: any) {
  if (c.req.header("x-role") !== "admin") {
    return c.json({ err: "forbidden" }, 403);
  }
  c.header("X-Admin", "yes");
  await next();
}

// 3. Named predicates & auth middlewares for hono/combine
const isPublic = (c: any) => c.req.header("x-public") === "1";
const keyAuthA = bearerAuth({ token: "alpha-tok" });
const keyAuthB = bearerAuth({ token: "beta-tok" });

// 4. Composed hono/combine bindings referencing named middlewares & predicates
const everyStack = every(addTrace, addAudit);
const guardedAdmin = except([isPublic, "/admin/open"], requireAdmin);
const anyKey = some(keyAuthA, keyAuthB);

app.use("*", brandMw);
app.use("/api/*", apiCors);
app.use("/api/*", everyStack);
app.use("/admin/*", guardedAdmin);
app.use("/multi/*", anyKey);
app.use("/bearer/*", except(isPublic, tokenAuth));

// 5. Named route handlers (const arrow, exported const, hoisted function decl)
const getApiInfo = (c: any) => c.json({ ok: true, id: c.req.param("id") });
export const exportedPing = (c: any) => c.text("pong");
const routeLocalMw = async (c: any, next: any) => {
  c.header("X-Route-Mw", "on");
  await next();
};

app.get("/api/items/:id", routeLocalMw, getApiInfo);
app.get("/ping", exportedPing);
app.get("/hoisted/:name", hoistedHello);
app.get("/admin/secret", (c) => c.text("secret-ok"));
app.get("/admin/open", (c) => c.text("open-ok"));
app.get("/multi/data", (c) => c.text("multi-ok"));
app.get("/bearer/data", (c) => c.text("bearer-ok"));

// 6. Named notFound handler
const customNotFound = (c: any) => c.json({ missing: c.req.path }, 404);
app.notFound(customNotFound);

function hoistedHello(c: any) {
  return c.text(\`hello:\${c.req.param("name")}\`);
}

export default app;
`,
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/combine");
      expect(code).not.toContain("hono/cors");
      expect(code).not.toContain("hono/powered-by");
      expect(code).not.toContain("hono/bearer-auth");
      expect(code).not.toContain("hono/factory");
      // Exported binding must remain exported
      expect(code).toContain("export const exportedPing");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const normHeaders = (r: Response) => {
        const entries = [...r.headers.entries()]
          .filter(([k]) => k !== "content-type")
          .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
        const ct = (r.headers.get("content-type") ?? "text/plain")
          .toLowerCase()
          .replace(/;\s*charset=utf-8/i, "");
        return [...entries, ["content-type", ct]];
      };

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("api item", new Request("http://localhost/api/items/42", { headers: { Origin: "https://example.com", "x-req-id": "r1" } }));
      await check("api item HEAD", new Request("http://localhost/api/items/42", { method: "HEAD", headers: { "x-req-id": "r2" } }));
      await check("ping", new Request("http://localhost/ping"));
      await check("hoisted", new Request("http://localhost/hoisted/pyris"));
      await check("admin denied", new Request("http://localhost/admin/secret"));
      await check("admin ok", new Request("http://localhost/admin/secret", { headers: { "x-role": "admin" } }));
      await check("admin bypass pred", new Request("http://localhost/admin/secret", { headers: { "x-public": "1" } }));
      await check("admin bypass path", new Request("http://localhost/admin/open"));
      await check("multi alpha", new Request("http://localhost/multi/data", { headers: { Authorization: "Bearer alpha-tok" } }));
      await check("multi beta", new Request("http://localhost/multi/data", { headers: { Authorization: "Bearer beta-tok" } }));
      await check("multi denied", new Request("http://localhost/multi/data", { headers: { Authorization: "Bearer gamma-tok" } }));
      await check("bearer ok", new Request("http://localhost/bearer/data", { headers: { Authorization: "Bearer secret-tok" } }));
      await check("bearer denied", new Request("http://localhost/bearer/data"));
      await check("bearer bypass", new Request("http://localhost/bearer/data", { headers: { "x-public": "1" } }));
      await check("notFound", new Request("http://localhost/nope"));
      await check("notFound HEAD", new Request("http://localhost/nope", { method: "HEAD" }));

      // Also verify named hoisted function `app.onError(handleAppError)` Zero-Context fusion
      const errEntry = `${dir}/err-app.ts`;
      const errOut = `${dir}/err-app.out.js`;
      writeFileSync(
        errEntry,
        `import { Hono } from "hono";
const app = new Hono();
const boomRoute = () => {
  throw new Error("kaboom");
};
app.get("/boom", boomRoute);
app.onError(handleAppError);
function handleAppError(err: Error, c: any) {
  return c.json({ error: err.message }, 500);
}
export default app;
`,
      );
      const errRes = Bun.spawnSync([bin, "build", errEntry, "-o", errOut, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(errRes.exitCode, errRes.stderr.toString()).toBe(0);
      expect(readFileSync(errOut, "utf8")).not.toContain("__PyrisContext");
      const { default: pErrApp } = await import(`${errOut}?t=${Date.now()}`);
      const { default: hErrApp } = await import(`${errEntry}?t=${Date.now()}`);
      const pErr = await pErrApp.fetch(new Request("http://localhost/boom"));
      const hErr = await hErrApp.fetch(new Request("http://localhost/boom"));
      expect(pErr.status).toBe(hErr.status);
      expect(await pErr.text()).toBe(await hErr.text());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("outer cors & requestId headers are preserved on official guard short-circuit 401/403/413 responses (Pyris === Hono v5)", async () => {
    const dir = mkdtempSync(`${import.meta.dir}/.tmp-cors-guards-`);
    try {
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.out.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { bodyLimit } from "hono/body-limit";
import { ipRestriction } from "hono/ip-restriction";
import { jwt } from "hono/jwt";
import { some } from "hono/combine";

const app = new Hono();

app.use("/bearer/*", requestId());
app.use("/bearer/*", cors({ origin: ["https://app.example.com"], credentials: true, exposeHeaders: ["X-Request-Id"] }));
app.use("/bearer/*", bearerAuth({ token: "secret" }));
app.get("/bearer/ok", (c) => c.text("ok"));

app.use("/basic/*", cors({ origin: ["https://app.example.com"] }));
app.use("/basic/*", basicAuth({ username: "u", password: "p" }));
app.get("/basic/ok", (c) => c.text("ok"));

app.use("/limit/*", cors({ origin: ["https://app.example.com"] }));
app.use("/limit/*", bodyLimit({ maxSize: 4 }));
app.post("/limit/ok", (c) => c.text("ok"));

app.use("/ip/*", cors({ origin: ["https://app.example.com"] }));
app.use("/ip/*", ipRestriction((c) => c.req.header("x-ip") || "", { denyList: ["1.2.3.4"] }));
app.get("/ip/ok", (c) => c.text("ok"));

app.use("/jwt/*", cors({ origin: ["https://app.example.com"] }));
app.use("/jwt/*", jwt({ secret: "s3cr3t", alg: "HS256" }));
app.get("/jwt/ok", (c) => c.text("ok"));

app.use("/wild/*", cors());
app.use("/wild/*", bearerAuth({ token: "secret" }));
app.get("/wild/ok", (c) => c.text("ok"));

app.use("/some/*", cors({ origin: ["https://app.example.com"] }));
app.use("/some/*", some(bearerAuth({ token: "a" }), basicAuth({ username: "u", password: "p" })));
app.get("/some/ok", (c) => c.text("ok"));

app.use("/dyn/*", cors({ origin: (origin) => (origin.endsWith(".example.com") ? origin : "") }));
app.use("/dyn/*", bearerAuth({ token: "secret" }));
app.get("/dyn/ok", (c) => c.text("ok"));

export default app;
`,
      );
      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const cases: Array<[string, Request]> = [
        [
          "bearer 401 allowed origin + requestId",
          new Request("http://localhost/bearer/ok", {
            headers: { Origin: "https://app.example.com", "X-Request-Id": "req-123" },
          }),
        ],
        [
          "bearer 401 disallowed origin",
          new Request("http://localhost/bearer/ok", {
            headers: { Origin: "https://evil.example.com", "X-Request-Id": "req-456" },
          }),
        ],
        [
          "bearer scoped 404 -> 401 allowed origin",
          new Request("http://localhost/bearer/missing", {
            headers: { Origin: "https://app.example.com", "X-Request-Id": "req-789" },
          }),
        ],
        [
          "basic 401 allowed origin",
          new Request("http://localhost/basic/ok", {
            headers: { Origin: "https://app.example.com" },
          }),
        ],
        [
          "bodyLimit 413 allowed origin",
          new Request("http://localhost/limit/ok", {
            method: "POST",
            headers: { Origin: "https://app.example.com", "Content-Type": "text/plain" },
            body: "123456789",
          }),
        ],
        [
          "ipRestriction 403 allowed origin",
          new Request("http://localhost/ip/ok", {
            headers: { Origin: "https://app.example.com", "x-ip": "1.2.3.4" },
          }),
        ],
        [
          "jwt 401 allowed origin",
          new Request("http://localhost/jwt/ok", {
            headers: { Origin: "https://app.example.com" },
          }),
        ],
        [
          "wildcard cors + bearer 401",
          new Request("http://localhost/wild/ok", {
            headers: { Origin: "https://any.example.com" },
          }),
        ],
        [
          "some(bearer, basic) 401 allowed origin",
          new Request("http://localhost/some/ok", {
            headers: { Origin: "https://app.example.com" },
          }),
        ],
        [
          "dynamic cors + bearer 401 allowed origin",
          new Request("http://localhost/dyn/ok", {
            headers: { Origin: "https://sub.example.com" },
          }),
        ],
        [
          "dynamic cors + bearer 401 denied origin",
          new Request("http://localhost/dyn/ok", {
            headers: { Origin: "https://evil.org" },
          }),
        ],
      ];

      for (const [label, req] of cases) {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(Object.fromEntries(pRes.headers.entries()), `${label} headers`).toEqual(
          Object.fromEntries(hRes.headers.entries()),
        );
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("cors() with pre-next Vary append (static/dynamic, outer/inner, GET/OPTIONS/404) fuses to Zero-Context and matches Hono v5", async () => {
    const dir = mkdtempSync(new URL("./dist/cors-pre-dyn-vary-", import.meta.url).pathname);
    try {
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.out.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { cors } from "hono/cors";

const app = new Hono();

// 1. Outer static Vary append + inner single-origin cors()
app.use("/a/*", async (c, next) => {
  c.header("Vary", "Accept-Language", { append: true });
  await next();
});
app.use("/a/*", cors({ origin: "https://app.example.com" }));
app.get("/a/data", (c) => c.json({ ok: "a" }));

// 2. Outer single-origin cors() + inner static Vary append
app.use("/b/*", cors({ origin: "https://app.example.com" }));
app.use("/b/*", async (c, next) => {
  c.header("Vary", "Accept-Language", { append: true });
  await next();
});
app.get("/b/data", (c) => c.json({ ok: "b" }));

// 3. Outer dynamic Vary append + inner list-origin cors()
app.use("/c/*", async (c, next) => {
  c.header("Vary", c.req.header("x-vary") || "Accept-Encoding", { append: true });
  await next();
});
app.use("/c/*", cors({ origin: ["https://a.test", "https://b.test"] }));
app.get("/c/data", (c) => c.json({ ok: "c" }));

// 4. Outer Vary: Origin append + inner single-origin cors() (Headers.append preserves duplicate Origin)
app.use("/d/*", async (c, next) => {
  c.header("Vary", "Origin", { append: true });
  await next();
});
app.use("/d/*", cors({ origin: "https://app.example.com" }));
app.get("/d/data", (c) => c.json({ ok: "d" }));

// 5. Outer Vary append + inner dynamic-origin cors() with explicit allowHeaders
app.use("/e/*", async (c, next) => {
  c.header("Vary", "Accept-Language", { append: true });
  await next();
});
app.use("/e/*", cors({ origin: (o) => (o.endsWith(".example.com") ? o : ""), allowHeaders: ["X-Api-Key"] }));
app.get("/e/data", (c) => c.json({ ok: "e" }));

export default app;
`,
      );
      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const cases: Array<[string, Request]> = [
        ["a GET allowed", new Request("http://localhost/a/data", { headers: { Origin: "https://app.example.com" } })],
        ["a GET denied", new Request("http://localhost/a/data", { headers: { Origin: "https://evil.example.com" } })],
        ["a OPTIONS", new Request("http://localhost/a/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com" } })],
        ["a OPTIONS rh", new Request("http://localhost/a/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com", "Access-Control-Request-Headers": "X-Custom" } })],
        ["a 404", new Request("http://localhost/a/missing", { headers: { Origin: "https://app.example.com" } })],
        ["b GET", new Request("http://localhost/b/data", { headers: { Origin: "https://app.example.com" } })],
        ["b OPTIONS", new Request("http://localhost/b/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com" } })],
        ["b OPTIONS rh", new Request("http://localhost/b/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com", "Access-Control-Request-Headers": "X-Custom" } })],
        ["b 404", new Request("http://localhost/b/missing", { headers: { Origin: "https://app.example.com" } })],
        ["c GET hdr", new Request("http://localhost/c/data", { headers: { Origin: "https://a.test", "x-vary": "X-Tenant" } })],
        ["c GET default", new Request("http://localhost/c/data", { headers: { Origin: "https://b.test" } })],
        ["c OPTIONS", new Request("http://localhost/c/data", { method: "OPTIONS", headers: { Origin: "https://a.test", "x-vary": "X-Tenant" } })],
        ["c OPTIONS rh", new Request("http://localhost/c/data", { method: "OPTIONS", headers: { Origin: "https://a.test", "x-vary": "X-Tenant", "Access-Control-Request-Headers": "X-Trace" } })],
        ["c 404", new Request("http://localhost/c/missing", { headers: { Origin: "https://a.test", "x-vary": "X-Tenant" } })],
        ["d GET", new Request("http://localhost/d/data", { headers: { Origin: "https://app.example.com" } })],
        ["d OPTIONS", new Request("http://localhost/d/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com" } })],
        ["d OPTIONS rh", new Request("http://localhost/d/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com", "Access-Control-Request-Headers": "X-Foo" } })],
        ["e GET allowed", new Request("http://localhost/e/data", { headers: { Origin: "https://sub.example.com" } })],
        ["e GET denied", new Request("http://localhost/e/data", { headers: { Origin: "https://evil.org" } })],
        ["e OPTIONS allowed", new Request("http://localhost/e/data", { method: "OPTIONS", headers: { Origin: "https://sub.example.com" } })],
        ["e OPTIONS denied", new Request("http://localhost/e/data", { method: "OPTIONS", headers: { Origin: "https://evil.org" } })],
        ["e 404", new Request("http://localhost/e/missing", { headers: { Origin: "https://sub.example.com" } })],
      ];

      const normHeaders = (h: Headers) => {
        const obj = Object.fromEntries(h.entries());
        if (obj["content-type"] === "application/json; charset=UTF-8") {
          obj["content-type"] = "application/json";
        }
        return obj;
      };
      for (const [label, req] of cases) {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes.headers), `${label} headers`).toEqual(normHeaders(hRes.headers));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("cors({ allowMethods: (origin, c) => ... }) sync/async callbacks, empty array, dynamic origin, outer Vary append, and except() fuse to Zero-Context and match Hono v5", async () => {
    const dir = mkdtempSync(new URL("./dist/cors-allow-methods-fn-", import.meta.url).pathname);
    try {
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.out.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { cors } from "hono/cors";
import { except } from "hono/combine";

async function lookupMethods(role: string): Promise<string[]> {
  return role === "admin" ? ["GET", "POST", "DELETE"] : ["GET"];
}

const app = new Hono();

// 1. Sync allowMethods callback + single origin (including empty array [] branch)
app.use("/m1/*", cors({
  origin: "https://app.example.com",
  allowMethods: (origin) => {
    if (origin === "https://app.example.com") return ["GET", "POST", "PATCH"];
    if (origin === "https://none.example.com") return [];
    return ["GET"];
  },
}));
app.get("/m1/data", (c) => c.json({ ok: "m1" }));

// 2. Async allowMethods callback reading c.req.header + outer pre-next Vary append
app.use("/m2/*", async (c, next) => {
  c.header("Vary", "Accept-Language", { append: true });
  await next();
});
app.use("/m2/*", cors({
  origin: ["https://a.test", "https://b.test"],
  allowMethods: async (_origin, c) => await lookupMethods(c.req.header("x-role") || "guest"),
}));
app.get("/m2/data", (c) => c.json({ ok: "m2" }));

// 3. Dynamic origin + dynamic allowMethods + explicit allowHeaders
app.use("/m3/*", cors({
  origin: (origin) => (origin.endsWith(".example.com") ? origin : ""),
  allowMethods: (origin) => (origin.startsWith("https://admin.") ? ["GET", "POST", "DELETE"] : ["GET"]),
  allowHeaders: ["X-Api-Key"],
}));
app.get("/m3/data", (c) => c.json({ ok: "m3" }));

// 4. hono/combine except() + cors({ allowMethods: fn })
app.use("/m4/*", except(
  (c) => c.req.header("x-skip") === "1",
  cors({
    origin: "https://app.example.com",
    allowMethods: (origin) => (origin === "https://app.example.com" ? ["GET", "PUT"] : ["GET"]),
  }),
));
app.get("/m4/data", (c) => c.json({ ok: "m4" }));

export default app;
`,
      );
      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/cors");
      expect(code).not.toContain("hono/combine");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const cases: Array<[string, Request]> = [
        ["m1 GET allowed", new Request("http://localhost/m1/data", { headers: { Origin: "https://app.example.com" } })],
        ["m1 OPTIONS allowed", new Request("http://localhost/m1/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com" } })],
        ["m1 OPTIONS allowed rh", new Request("http://localhost/m1/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com", "Access-Control-Request-Headers": "X-Custom" } })],
        ["m1 OPTIONS empty methods", new Request("http://localhost/m1/data", { method: "OPTIONS", headers: { Origin: "https://none.example.com" } })],
        ["m1 OPTIONS fallback", new Request("http://localhost/m1/data", { method: "OPTIONS", headers: { Origin: "https://other.test" } })],
        ["m1 OPTIONS no origin", new Request("http://localhost/m1/data", { method: "OPTIONS" })],
        ["m1 404", new Request("http://localhost/m1/missing", { headers: { Origin: "https://app.example.com" } })],
        ["m2 GET", new Request("http://localhost/m2/data", { headers: { Origin: "https://a.test", "x-role": "admin" } })],
        ["m2 OPTIONS admin", new Request("http://localhost/m2/data", { method: "OPTIONS", headers: { Origin: "https://a.test", "x-role": "admin" } })],
        ["m2 OPTIONS guest rh", new Request("http://localhost/m2/data", { method: "OPTIONS", headers: { Origin: "https://b.test", "Access-Control-Request-Headers": "X-Trace" } })],
        ["m3 GET admin", new Request("http://localhost/m3/data", { headers: { Origin: "https://admin.example.com" } })],
        ["m3 OPTIONS admin", new Request("http://localhost/m3/data", { method: "OPTIONS", headers: { Origin: "https://admin.example.com" } })],
        ["m3 OPTIONS user", new Request("http://localhost/m3/data", { method: "OPTIONS", headers: { Origin: "https://user.example.com" } })],
        ["m3 OPTIONS denied", new Request("http://localhost/m3/data", { method: "OPTIONS", headers: { Origin: "https://evil.org" } })],
        ["m4 OPTIONS normal", new Request("http://localhost/m4/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com" } })],
        ["m4 OPTIONS skipped", new Request("http://localhost/m4/data", { method: "OPTIONS", headers: { Origin: "https://app.example.com", "x-skip": "1" } })],
        ["m4 GET normal", new Request("http://localhost/m4/data", { headers: { Origin: "https://app.example.com" } })],
      ];

      const normHeaders = (h: Headers) => {
        const obj = Object.fromEntries(h.entries());
        if (obj["content-type"] === "application/json; charset=UTF-8") {
          obj["content-type"] = "application/json";
        }
        return obj;
      };
      for (const [label, req] of cases) {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes.headers), `${label} headers`).toEqual(normHeaders(hRes.headers));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("requestId({ generator: (c) => ... }) fuses to Zero-Context and matches Hono v5", async () => {
    const dir = mkdtempSync(new URL("./dist/reqid-gen-", import.meta.url).pathname);
    try {
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.pyris.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { requestId } from "hono/request-id";
import { except } from "hono/combine";

type Env = { Variables: { requestId: string; org: string } };
const app = new Hono<Env>();

// 1. Arrow-expression generator with c.req.header + c.req.method (including 404)
app.use(
  "/r1/*",
  requestId({
    generator: (c) => "req-" + (c.req.header("x-tenant") ?? "anon") + "-" + c.req.method,
  }),
);
app.get("/r1/data", (c) => c.json({ id: c.get("requestId") }));

// 2. Block-body generator with custom headerName + limitLength + c.req.query
app.use(
  "/r2/*",
  requestId({
    headerName: "X-Trace-Id",
    limitLength: 8,
    generator: (c) => {
      const p = c.req.query("p") ?? "def";
      return \`tr-\${p}\`;
    },
  }),
);
app.get("/r2/data", (c) => c.json({ id: c.get("requestId") }));

// 3. Empty headerName + 0-arg generator (sets variable, omits response header)
app.use(
  "/r3/*",
  requestId({
    headerName: "",
    generator: () => "no-hdr-id",
  }),
);
app.get("/r3/data", (c) => c.json({ id: c.get("requestId") }));

// 4. Generator reading outer c.set("org") + route c.req.param("id")
app.use("/r4/*", async (c, next) => {
  c.set("org", c.req.header("x-org") ?? "pub");
  await next();
});
app.use(
  "/r4/*",
  requestId({
    generator: (c) => \`\${c.get("org")}-\${c.req.param("id") ?? "none"}\`,
  }),
);
app.get("/r4/items/:id", (c) => c.json({ id: c.get("requestId"), org: c.get("org") }));

// 5. hono/combine except() + requestId({ generator })
app.use(
  "/r5/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    requestId({
      generator: (c) => "ex-" + c.req.path.replaceAll("/", "_"),
    }),
  ),
);
app.get("/r5/data", (c) => c.json({ id: c.get("requestId") ?? null }));

export default app;
`,
      );
      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/request-id");
      expect(code).not.toContain("hono/combine");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const cases: Array<[string, Request]> = [
        ["r1 missing header", new Request("http://localhost/r1/data", { headers: { "x-tenant": "acme" } })],
        ["r1 default tenant", new Request("http://localhost/r1/data")],
        ["r1 valid incoming header", new Request("http://localhost/r1/data", { headers: { "X-Request-Id": "client-123", "x-tenant": "acme" } })],
        ["r1 invalid incoming header", new Request("http://localhost/r1/data", { headers: { "X-Request-Id": "bad id!", "x-tenant": "acme" } })],
        ["r1 404", new Request("http://localhost/r1/missing", { headers: { "x-tenant": "nf" } })],
        ["r2 missing header with query", new Request("http://localhost/r2/data?p=alpha")],
        ["r2 valid short header", new Request("http://localhost/r2/data?p=alpha", { headers: { "X-Trace-Id": "ok-123" } })],
        ["r2 over limitLength", new Request("http://localhost/r2/data?p=beta", { headers: { "X-Trace-Id": "too-long-99" } })],
        ["r3 empty headerName", new Request("http://localhost/r3/data", { headers: { "X-Request-Id": "ignored" } })],
        ["r4 outer c.get + param", new Request("http://localhost/r4/items/42", { headers: { "x-org": "eng" } })],
        ["r4 incoming overrides generator", new Request("http://localhost/r4/items/42", { headers: { "x-org": "eng", "X-Request-Id": "fixed-9" } })],
        ["r5 except not skipped", new Request("http://localhost/r5/data")],
        ["r5 except skipped", new Request("http://localhost/r5/data", { headers: { "x-skip": "1" } })],
      ];

      const normHeaders = (h: Headers) => {
        const obj = Object.fromEntries(h.entries());
        if (obj["content-type"] === "application/json; charset=UTF-8") {
          obj["content-type"] = "application/json";
        }
        return obj;
      };
      for (const [label, req] of cases) {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes.headers), `${label} headers`).toEqual(normHeaders(hRes.headers));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("bodyLimit({ onError }) custom callback Zero-Context AOT parity with Hono v5", async () => {
    const dir = mkdtempSync(new URL("./dist/body-limit-onerror-", import.meta.url).pathname);
    try {
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.pyris.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { except } from "hono/combine";
import { HTTPException } from "hono/http-exception";

type Env = { Variables: { tenant: string } };
const app = new Hono<Env>();

// 1. Expression-body onError returning c.json(..., 413) with c.req.path
app.use(
  "/b1/*",
  bodyLimit({
    maxSize: 16,
    onError: (c) => c.json({ error: "too_large", path: c.req.path }, 413),
  }),
);
app.post("/b1/upload", async (c) => c.json({ ok: true, len: (await c.req.text()).length }));

// 2. Block-body onError reading outer c.get("tenant") + c.req.param("id") with outer cors() + requestId()
app.use("/b2/*", cors({ origin: "*" }));
app.use("/b2/*", requestId({ generator: () => "rid-fixed-1" }));
app.use("/b2/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "anon");
  await next();
});
app.use(
  "/b2/*",
  bodyLimit({
    maxSize: 10,
    onError: (c) => {
      return c.text("custom:" + (c.req.param("id") ?? "none") + ":" + c.get("tenant"), 413);
    },
  }),
);
app.post("/b2/items/:id", async (c) =>
  c.json({ id: c.req.param("id"), tenant: c.get("tenant"), body: await c.req.text() }),
);

// 3. Throwing custom HTTPException from onError
app.use(
  "/b3/*",
  bodyLimit({
    maxSize: 8,
    onError: (c) => {
      throw new HTTPException(413, { message: "thrown_limit:" + c.req.path });
    },
  }),
);
app.post("/b3/push", async (c) => c.text("ok:" + (await c.req.text())));

// 4. hono/combine except() + bodyLimit({ onError })
app.use(
  "/b4/*",
  except(
    (c) => c.req.header("x-unlimited") === "1",
    bodyLimit({
      maxSize: 8,
      onError: (c) => c.json({ over: true }, 413),
    }),
  ),
);
app.post("/b4/data", async (c) => c.json({ len: (await c.req.text()).length }));

export default app;
`,
      );
      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain('"hono/body-limit"');
      expect(code).not.toContain('"hono/combine"');

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const makeStreamReq = (url: string, chunks: string[], headers: Record<string, string> = {}) =>
        new Request(url, {
          method: "POST",
          headers,
          body: new ReadableStream({
            start(ctrl) {
              for (const ch of chunks) ctrl.enqueue(new TextEncoder().encode(ch));
              ctrl.close();
            },
          }),
        });

      const cases: Array<[string, () => Request]> = [
        [
          "b1 within limit (content-length)",
          () =>
            new Request("http://localhost/b1/upload", {
              method: "POST",
              headers: { "content-length": "5" },
              body: "hello",
            }),
        ],
        [
          "b1 over limit (content-length)",
          () =>
            new Request("http://localhost/b1/upload", {
              method: "POST",
              headers: { "content-length": "25" },
              body: "1234567890123456789012345",
            }),
        ],
        [
          "b1 within limit (stream)",
          () => makeStreamReq("http://localhost/b1/upload", ["hello", "world"]),
        ],
        [
          "b1 over limit (stream)",
          () => makeStreamReq("http://localhost/b1/upload", ["1234567890", "1234567890"]),
        ],
        [
          "b1 404 over limit",
          () =>
            new Request("http://localhost/b1/missing", {
              method: "POST",
              headers: { "content-length": "25" },
              body: "1234567890123456789012345",
            }),
        ],
        [
          "b2 within limit with tenant+param+cors+rid",
          () =>
            new Request("http://localhost/b2/items/42", {
              method: "POST",
              headers: { "content-length": "4", "x-tenant": "acme" },
              body: "test",
            }),
        ],
        [
          "b2 over limit (content-length) retains cors+rid+tenant+param",
          () =>
            new Request("http://localhost/b2/items/42", {
              method: "POST",
              headers: { "content-length": "15", "x-tenant": "acme" },
              body: "123456789012345",
            }),
        ],
        [
          "b2 over limit (stream) retains cors+rid+tenant+param",
          () =>
            makeStreamReq("http://localhost/b2/items/99", ["123456", "789012"], {
              "x-tenant": "beta",
            }),
        ],
        [
          "b3 within limit",
          () =>
            new Request("http://localhost/b3/push", {
              method: "POST",
              headers: { "content-length": "4" },
              body: "good",
            }),
        ],
        [
          "b3 over limit throws custom HTTPException",
          () =>
            new Request("http://localhost/b3/push", {
              method: "POST",
              headers: { "content-length": "12" },
              body: "123456789012",
            }),
        ],
        [
          "b4 except not bypassed over limit",
          () =>
            new Request("http://localhost/b4/data", {
              method: "POST",
              headers: { "content-length": "12" },
              body: "123456789012",
            }),
        ],
        [
          "b4 except bypassed over limit",
          () =>
            new Request("http://localhost/b4/data", {
              method: "POST",
              headers: { "content-length": "12", "x-unlimited": "1" },
              body: "123456789012",
            }),
        ],
      ];

      const normHeaders = (r: Response) => {
        const entries = [...r.headers.entries()]
          .filter(([k]) => k !== "content-type")
          .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
        const ct = (r.headers.get("content-type") ?? "text/plain")
          .toLowerCase()
          .replace(/;\s*charset=utf-8/i, "");
        return [...entries, ["content-type", ct]];
      };
      for (const [label, mkReq] of cases) {
        const hRes = await honoApp.fetch(mkReq());
        const pRes = await pyrisApp.fetch(mkReq());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("timeout(ms, exceptionFactory) custom HTTPException Zero-Context AOT parity with Hono v5", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const { join } = await import("node:path");
    const dir = join(import.meta.dir, `.tmp-timeout-cb-${Date.now()}`);
    mkdirSync(dir, { recursive: true });
    try {
      const entry = join(dir, "app.ts");
      const out = join(dir, "out.js");
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { timeout } from "hono/timeout";
import { HTTPException } from "hono/http-exception";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { except } from "hono/combine";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const app = new Hono<{ Variables: { tenant: string } }>();

app.use(
  "/t1/*",
  timeout(30, (c) => new HTTPException(408, { message: \`slow:\${c.req.path}\` })),
);
app.get("/t1/fast", async (c) => c.text("fast-ok"));
app.get("/t1/slow", async (c) => {
  await sleep(75);
  return c.text("too-late");
});

app.use("/t2/*", cors({ origin: "https://app.test" }));
app.use("/t2/*", requestId({ generator: () => "rid-to-1" }));
app.use("/t2/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") || "anon");
  await next();
});
app.use(
  "/t2/*",
  timeout(30, (c) =>
    new HTTPException(504, {
      res: Response.json(
        { err: "timeout", tenant: c.get("tenant"), id: c.req.param("id") },
        { status: 504, headers: { "x-retry-after": "5" } },
      ),
    }),
  ),
);
app.get("/t2/items/:id", async (c) => {
  await sleep(75);
  return c.json({ ok: true });
});

app.use("/t3/static/*", timeout(30, new HTTPException(503, { message: "Busy" })));
app.get("/t3/static/slow", async (c) => {
  await sleep(75);
  return c.text("late");
});

app.use(
  "/t3/block/*",
  timeout(30, (c) => {
    return new HTTPException(504, { message: "blk:" + c.req.method });
  }),
);
app.get("/t3/block/slow", async (c) => {
  await sleep(75);
  return c.text("late");
});

app.use(
  "/t3/fn/*",
  timeout(30, function (c) {
    return new HTTPException(408, { message: "fn:" + c.req.path });
  }),
);
app.get("/t3/fn/slow", async (c) => {
  await sleep(75);
  return c.text("late");
});

app.use(
  "/t4/*",
  except(
    (c) => c.req.header("x-no-timeout") === "1",
    timeout(25, () => new HTTPException(504, { message: "guarded" })),
  ),
);
app.get("/t4/work", async (c) => {
  await sleep(65);
  return c.text("done");
});

export default app;
`,
      );
      const bin = join(process.cwd(), "target/debug/pyris");
      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stderr: "pipe",
        stdout: "pipe",
      });
      if (res.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${res.stdout.toString()}\n${res.stderr.toString()}`,
        );
      }

      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/timeout");
      expect(code).not.toContain("hono/http-exception");
      expect(code).not.toContain("hono/combine");

      const honoApp = (await import(`${entry}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${out}?t=${Date.now()}`)).default;

      const cases: Array<[string, () => Request]> = [
        ["t1 fast", () => new Request("http://localhost/t1/fast")],
        ["t1 slow 408", () => new Request("http://localhost/t1/slow")],
        ["t1 slow HEAD", () => new Request("http://localhost/t1/slow", { method: "HEAD" })],
        [
          "t2 slow 504 JSON + cors + rid + tenant + param",
          () =>
            new Request("http://localhost/t2/items/42", {
              headers: { origin: "https://app.test", "x-tenant": "acme" },
            }),
        ],
        ["t3 static HTTPException 503", () => new Request("http://localhost/t3/static/slow")],
        ["t3 block arrow 504", () => new Request("http://localhost/t3/block/slow")],
        ["t3 function expr 408", () => new Request("http://localhost/t3/fn/slow")],
        ["t4 except enforced 504", () => new Request("http://localhost/t4/work")],
        [
          "t4 except bypassed 200",
          () => new Request("http://localhost/t4/work", { headers: { "x-no-timeout": "1" } }),
        ],
      ];

      const normHeaders = (r: Response) => {
        const entries = [...r.headers.entries()]
          .filter(([k]) => k !== "content-type")
          .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
        const ct = (r.headers.get("content-type") ?? "text/plain")
          .toLowerCase()
          .replace(/;\s*charset=utf-8/i, "");
        return [...entries, ["content-type", ct]];
      };
      for (const [label, mkReq] of cases) {
        const [hRes, pRes] = await Promise.all([honoApp.fetch(mkReq()), pyrisApp.fetch(mkReq())]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("timing({ enabled, crossOrigin }) callbacks Zero-Context AOT parity with Hono v5", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const { join } = await import("node:path");
    const dir = join(import.meta.dir, `.tmp-timing-cb-${Date.now()}`);
    mkdirSync(dir, { recursive: true });
    try {
      const entry = join(dir, "app.ts");
      const out = join(dir, "out.js");
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { timing, setMetric } from "hono/timing";
import { except } from "hono/combine";

const app = new Hono<{ Variables: { role: string } }>();

app.use(
  "/t1/*",
  timing({
    enabled: (c) => c.req.header("x-debug") === "1",
    crossOrigin: (c) => c.req.header("x-tao") || false,
  }),
);
app.get("/t1/ok", (c) => c.text("t1-ok"));

app.use("/t2/*", async (c, next) => {
  c.set("role", c.req.header("x-role") || "guest");
  await next();
});
app.use(
  "/t2/items/:id",
  timing({
    enabled: (c) => c.get("role") === "admin",
    crossOrigin: (c) => c.req.param("id") === "42",
  }),
);
app.get("/t2/items/:id", async (c) => {
  setMetric(c, "db", 12.5, "DB Query");
  return c.json({ id: c.req.param("id"), role: c.get("role") });
});

app.use(
  "/t3/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    timing({
      enabled: (c) => {
        return c.req.query("t") === "1";
      },
      crossOrigin: function (c) {
        return "https://fn.test";
      },
    }),
  ),
);
app.get("/t3/ping", (c) => c.text("pong"));

export default app;
`,
      );
      const proc = Bun.spawnSync(
        [
          join(process.cwd(), "target/debug/pyris"),
          "build",
          entry,
          "-o",
          out,
          "--explain",
          "--fail-on-fallback",
        ],
        { stderr: "pipe", stdout: "pipe" },
      );
      if (proc.exitCode !== 0) {
        throw new Error(
          `pyris build failed (exit ${proc.exitCode}):\n${proc.stdout.toString()}\n${proc.stderr.toString()}`,
        );
      }
      const code = readFileSync(out, "utf-8");
      expect(code).toContain("__pyris_timing_end");
      expect(code).toContain("__pyris_timing_finish");

      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);
      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);

      const cases: Array<[string, () => Request]> = [
        ["t1 disabled", () => new Request("http://localhost/t1/ok")],
        [
          "t1 enabled no tao",
          () => new Request("http://localhost/t1/ok", { headers: { "x-debug": "1" } }),
        ],
        [
          "t1 enabled with tao",
          () =>
            new Request("http://localhost/t1/ok", {
              headers: { "x-debug": "1", "x-tao": "https://metrics.test" },
            }),
        ],
        ["t1 404 disabled", () => new Request("http://localhost/t1/missing")],
        [
          "t1 404 enabled",
          () =>
            new Request("http://localhost/t1/missing", {
              headers: { "x-debug": "1", "x-tao": "https://404.test" },
            }),
        ],
        [
          "t2 admin param 42 (tao *)",
          () => new Request("http://localhost/t2/items/42", { headers: { "x-role": "admin" } }),
        ],
        [
          "t2 admin param 99 (no tao)",
          () => new Request("http://localhost/t2/items/99", { headers: { "x-role": "admin" } }),
        ],
        [
          "t2 guest (disabled)",
          () => new Request("http://localhost/t2/items/42", { headers: { "x-role": "guest" } }),
        ],
        ["t3 enabled", () => new Request("http://localhost/t3/ping?t=1")],
        ["t3 disabled by query", () => new Request("http://localhost/t3/ping?t=0")],
        [
          "t3 skipped by except",
          () => new Request("http://localhost/t3/ping?t=1", { headers: { "x-skip": "1" } }),
        ],
      ];

      const normHeaders = (r: Response) => {
        const entries = [...r.headers.entries()]
          .filter(([k]) => k !== "content-type")
          .map(([k, v]): [string, string] => [
            k,
            k === "server-timing" ? v.replace(/dur=[0-9.]+/g, "dur=<N>") : v,
          ])
          .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
        const ct = (r.headers.get("content-type") ?? "text/plain")
          .toLowerCase()
          .replace(/;\s*charset=utf-8/i, "");
        return [...entries, ["content-type", ct]];
      };
      for (const [label, mkReq] of cases) {
        const hRes = await honoApp.fetch(mkReq());
        const pRes = await pyrisApp.fetch(mkReq());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
      }

      // Single-scope app must also eliminate __PyrisContext completely (including 404 fusion)
      const singleEntry = join(dir, "single.ts");
      const singleOut = join(dir, "single.compiled.js");
      writeFileSync(
        singleEntry,
        `import { Hono } from "hono";
import { timing } from "hono/timing";
import { except } from "hono/combine";

const app = new Hono();
app.use(
  "*",
  except(
    (c) => c.req.header("x-skip") === "1",
    timing({
      enabled: (c) => c.req.header("x-debug") === "1",
      crossOrigin: (c) => c.req.header("x-tao") || false,
    }),
  ),
);
app.get("/ok", (c) => c.text("ok"));
export default app;
`,
      );
      const singleProc = Bun.spawnSync(
        [
          join(process.cwd(), "target/debug/pyris"),
          "build",
          singleEntry,
          "-o",
          singleOut,
          "--fail-on-fallback",
        ],
        { stderr: "pipe", stdout: "pipe" },
      );
      if (singleProc.exitCode !== 0) {
        throw new Error(
          `single pyris build failed:\n${singleProc.stdout.toString()}\n${singleProc.stderr.toString()}`,
        );
      }
      const singleCode = readFileSync(singleOut, "utf-8");
      expect(singleCode).not.toContain("__PyrisContext");
      expect(singleCode).not.toContain("hono/timing");
      expect(singleCode).not.toContain("hono/combine");

      const { default: singleHono } = await import(`${singleEntry}?t=${Date.now()}`);
      const { default: singlePyris } = await import(`${singleOut}?t=${Date.now()}`);
      for (const [label, mkReq] of [
        [
          "single ok enabled",
          () =>
            new Request("http://localhost/ok", {
              headers: { "x-debug": "1", "x-tao": "https://s.test" },
            }),
        ],
        ["single ok disabled", () => new Request("http://localhost/ok")],
        [
          "single 404 enabled",
          () => new Request("http://localhost/miss", { headers: { "x-debug": "1" } }),
        ],
        [
          "single 404 skipped",
          () => new Request("http://localhost/miss", { headers: { "x-debug": "1", "x-skip": "1" } }),
        ],
      ] as Array<[string, () => Request]>) {
        const hRes = await singleHono.fetch(mkReq());
        const pRes = await singlePyris.fetch(mkReq());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("bearerAuth & basicAuth dynamic error message callbacks Zero-Context AOT parity with Hono v5", async () => {
    const { mkdirSync } = await import("node:fs");
    const { join } = await import("node:path");
    const dir = join(
      process.cwd(),
      "tests/e2e/dist/cycle107-auth-msg-callbacks",
    );
    mkdirSync(dir, { recursive: true });
    const entry = join(dir, "app.ts");
    const out = join(dir, "app.compiled.js");
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { except } from "hono/combine";

const app = new Hono<{ Variables: { role: string } }>();

app.use("/b1/*", cors({ origin: "https://app.test" }));
app.use("/b1/*", requestId());
app.use("/b1/*", async (c, next) => {
  c.set("role", c.req.header("x-role") || "guest");
  await next();
});
app.use(
  "/b1/*",
  bearerAuth({
    token: "secret-123",
    noAuthenticationHeader: {
      message: (c) => ({ error: "missing", path: c.req.path }),
      wwwAuthenticateHeader: (c) => ({ realm: c.req.header("x-realm") || "api" }),
    },
    invalidAuthenticationHeader: {
      message: (c) => \`malformed:\${c.req.header("x-req") || "none"}\`,
    },
    invalidToken: {
      message: async (c) =>
        new Response(
          JSON.stringify({ code: "bad_tok", role: c.get("role") }),
          { status: 403, headers: { "x-auth-err": "1", "content-type": "application/json" } },
        ),
    },
  }),
);
app.get("/b1/data", (c) => c.json({ ok: true, role: c.get("role") }));

app.use(
  "/b2/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    basicAuth({
      username: "alice",
      password: "pw",
      realm: "Admin",
      invalidUserMessage: (c) => ({ error: "denied", path: c.req.path }),
    }),
  ),
);
app.get("/b2/panel", (c) => c.text("panel"));

app.use(
  "/b3/*",
  basicAuth({
    verifyUser: async (u, p) => u === "bob" && p === "ok",
    invalidUserMessage: async (c) => \`nope:\${c.req.header("x-who") || "anon"}\`,
  }),
);
app.get("/b3/secret", (c) => c.text("secret"));

export default app;
`,
      );

      const proc = Bun.spawnSync(
        [
          join(process.cwd(), "target/debug/pyris"),
          "build",
          entry,
          "-o",
          out,
          "--explain",
          "--fail-on-fallback",
        ],
        { stderr: "pipe", stdout: "pipe" },
      );
      if (proc.exitCode !== 0) {
        throw new Error(
          `pyris build failed (exit ${proc.exitCode}):\n${proc.stdout.toString()}\n${proc.stderr.toString()}`,
        );
      }

      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);
      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);

      const normHeaders = (r: Response) => {
        const entries = [...r.headers.entries()]
          .filter(([k]) => k !== "content-type" && k !== "x-request-id")
          .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
        const ct = (r.headers.get("content-type") ?? "text/plain")
          .toLowerCase()
          .replace(/;\s*charset=utf-8/i, "");
        return [...entries, ["content-type", ct], ["has-rid", String(r.headers.has("x-request-id"))]];
      };

      const cases: Array<[string, () => Request]> = [
        [
          "b1 missing auth (JSON + dynamic WWW-Auth + CORS + requestId)",
          () =>
            new Request("http://localhost/b1/data", {
              headers: { origin: "https://app.test", "x-realm": "v2" },
            }),
        ],
        [
          "b1 missing auth HEAD",
          () =>
            new Request("http://localhost/b1/data", {
              method: "HEAD",
              headers: { origin: "https://app.test" },
            }),
        ],
        [
          "b1 malformed auth (string cb)",
          () =>
            new Request("http://localhost/b1/data", {
              headers: { authorization: "Basic abc", "x-req": "r7", origin: "https://app.test" },
            }),
        ],
        [
          "b1 invalid token (async Response cb + c.get)",
          () =>
            new Request("http://localhost/b1/data", {
              headers: { authorization: "Bearer wrong", "x-role": "ops", origin: "https://app.test" },
            }),
        ],
        [
          "b1 valid token",
          () =>
            new Request("http://localhost/b1/data", {
              headers: { authorization: "Bearer secret-123", "x-role": "ops", origin: "https://app.test" },
            }),
        ],
        [
          "b2 basic missing (static creds + JSON cb)",
          () => new Request("http://localhost/b2/panel"),
        ],
        [
          "b2 basic wrong creds",
          () =>
            new Request("http://localhost/b2/panel", {
              headers: { authorization: `Basic ${btoa("alice:bad")}` },
            }),
        ],
        [
          "b2 basic valid creds",
          () =>
            new Request("http://localhost/b2/panel", {
              headers: { authorization: `Basic ${btoa("alice:pw")}` },
            }),
        ],
        [
          "b2 bypassed via except",
          () => new Request("http://localhost/b2/panel", { headers: { "x-bypass": "1" } }),
        ],
        [
          "b3 async verifyUser + async string cb missing",
          () => new Request("http://localhost/b3/secret", { headers: { "x-who": "u1" } }),
        ],
        [
          "b3 async verifyUser + async string cb wrong",
          () =>
            new Request("http://localhost/b3/secret", {
              headers: { authorization: `Basic ${btoa("bob:no")}`, "x-who": "u2" },
            }),
        ],
        [
          "b3 async verifyUser valid",
          () =>
            new Request("http://localhost/b3/secret", {
              headers: { authorization: `Basic ${btoa("bob:ok")}` },
            }),
        ],
      ];

      for (const [label, mkReq] of cases) {
        const hRes = await honoApp.fetch(mkReq());
        const pRes = await pyrisApp.fetch(mkReq());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
      }

      // Single-scope app must eliminate __PyrisContext and prune hono/bearer-auth & hono/combine
      const singleEntry = join(dir, "single.ts");
      const singleOut = join(dir, "single.compiled.js");
      writeFileSync(
        singleEntry,
        `import { Hono } from "hono";
import { bearerAuth } from "hono/bearer-auth";
import { except } from "hono/combine";

const app = new Hono();
app.use(
  "*",
  except(
    (c) => c.req.header("x-pub") === "1",
    bearerAuth({
      token: "tok",
      noAuthenticationHeader: { message: (c) => ({ err: "no_hdr", p: c.req.path }) },
      invalidToken: { message: { err: "bad_tok" } },
    }),
  ),
);
app.get("/ok", (c) => c.text("ok"));
export default app;
`,
      );
      const singleProc = Bun.spawnSync(
        [
          join(process.cwd(), "target/debug/pyris"),
          "build",
          singleEntry,
          "-o",
          singleOut,
          "--fail-on-fallback",
        ],
        { stderr: "pipe", stdout: "pipe" },
      );
      if (singleProc.exitCode !== 0) {
        throw new Error(
          `single pyris build failed:\n${singleProc.stdout.toString()}\n${singleProc.stderr.toString()}`,
        );
      }
      const singleCode = readFileSync(singleOut, "utf-8");
      expect(singleCode).not.toContain("__PyrisContext");
      expect(singleCode).not.toContain("hono/bearer-auth");
      expect(singleCode).not.toContain("hono/combine");

      const { default: singleHono } = await import(`${singleEntry}?t=${Date.now()}`);
      const { default: singlePyris } = await import(`${singleOut}?t=${Date.now()}`);
      for (const [label, mkReq] of [
        ["single missing", () => new Request("http://localhost/ok")],
        [
          "single bad tok (static obj)",
          () => new Request("http://localhost/ok", { headers: { authorization: "Bearer nope" } }),
        ],
        [
          "single ok",
          () => new Request("http://localhost/ok", { headers: { authorization: "Bearer tok" } }),
        ],
        ["single 404 missing", () => new Request("http://localhost/miss")],
        [
          "single 404 bypassed",
          () => new Request("http://localhost/miss", { headers: { "x-pub": "1" } }),
        ],
      ] as Array<[string, () => Request]>) {
        const hRes = await singleHono.fetch(mkReq());
        const pRes = await singlePyris.fetch(mkReq());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("ipRestriction(getConnInfo, rules, onError) 3rd-arg callback Zero-Context AOT parity with Hono v5", async () => {
    const dir = mkdtempSync(new URL("./dist/ip-restriction-onerror-", import.meta.url).pathname);
    try {
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.pyris.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { except } from "hono/combine";
import { HTTPException } from "hono/http-exception";

type Env = { Variables: { tenant: string } };
const app = new Hono<Env>();

async function formatBlockedIp(addr: string): Promise<string> {
  return "ip=" + addr;
}

// 1. Expression-body onError(remote, c) with denyList (static + CIDR), missing/invalid IP, HEAD, 404
app.use(
  "/i1/*",
  ipRestriction(
    (c) => c.req.header("x-ip") || "",
    { denyList: ["1.2.3.4", "10.0.0.0/8"] },
    (remote, c) => c.json({ blocked: remote.addr, type: remote.type, path: c.req.path }, 403),
  ),
);
app.get("/i1/ping", (c) => c.text("pong"));

// 2. Destructured ({ addr, type }, c) block-body onError with allowList, outer cors() + requestId() + c.set() + :id
app.use("/i2/*", cors({ origin: "*" }));
app.use("/i2/*", requestId({ generator: () => "rid-ip-1" }));
app.use("/i2/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "anon");
  await next();
});
app.use(
  "/i2/*",
  ipRestriction(
    (c) => ({ remote: { address: c.req.header("x-ip") || "", addressType: "IPv4" as const } }),
    { allowList: ["192.168.0.0/16"] },
    ({ addr, type }, c) => {
      return c.text(
        "denied:" + addr + ":" + type + ":" + (c.req.param("id") ?? "none") + ":" + c.get("tenant"),
        403,
      );
    },
  ),
);
app.get("/i2/items/:id", (c) => c.json({ id: c.req.param("id"), tenant: c.get("tenant") }));

// 3. Throwing HTTPException from onError
app.use(
  "/i3/*",
  ipRestriction(
    (c) => c.req.header("x-ip") || "",
    { denyList: ["1.2.3.4"] },
    (remote) => {
      throw new HTTPException(451, { message: "legal:" + remote.addr });
    },
  ),
);
app.get("/i3/doc", (c) => c.text("doc-ok"));

// 4. Async onError with user helper call
app.use(
  "/i4/*",
  ipRestriction(
    (c) => c.req.header("x-ip") || "",
    { denyList: ["1.2.3.4"] },
    async (remote, c) => c.json({ asyncBlocked: await formatBlockedIp(remote.addr), type: remote.type }, 403),
  ),
);
app.get("/i4/check", (c) => c.text("check-ok"));

// 5. hono/combine except() + ipRestriction(..., onError)
app.use(
  "/i5/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    ipRestriction(
      (c) => c.req.header("x-ip") || "",
      { denyList: ["1.2.3.4"] },
      (remote, c) => c.json({ via: "except", addr: remote.addr }, 403),
    ),
  ),
);
app.get("/i5/secret", (c) => c.text("secret-ok"));

// 6. Explicit undefined 3rd arg falls back to default 403 Forbidden
app.use(
  "/i6/*",
  ipRestriction((c) => c.req.header("x-ip") || "", { denyList: ["1.2.3.4"] }, undefined),
);
app.get("/i6/open", (c) => c.text("open-ok"));

export default app;
`,
      );
      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain('"hono/ip-restriction"');
      expect(code).not.toContain('"hono/combine"');

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const cases: Array<[string, () => Request]> = [
        ["i1 allowed", () => new Request("http://localhost/i1/ping", { headers: { "x-ip": "192.168.1.5" } })],
        ["i1 denied static", () => new Request("http://localhost/i1/ping", { headers: { "x-ip": "1.2.3.4" } })],
        ["i1 denied cidr", () => new Request("http://localhost/i1/ping", { headers: { "x-ip": "10.1.2.3" } })],
        ["i1 missing ip", () => new Request("http://localhost/i1/ping")],
        ["i1 invalid ip", () => new Request("http://localhost/i1/ping", { headers: { "x-ip": "not-an-ip" } })],
        ["i1 HEAD denied", () => new Request("http://localhost/i1/ping", { method: "HEAD", headers: { "x-ip": "1.2.3.4" } })],
        ["i1 404 denied", () => new Request("http://localhost/i1/missing", { headers: { "x-ip": "1.2.3.4" } })],
        ["i1 404 HEAD denied", () => new Request("http://localhost/i1/missing", { method: "HEAD", headers: { "x-ip": "1.2.3.4" } })],
        ["i2 allowed", () => new Request("http://localhost/i2/items/42", { headers: { "x-ip": "192.168.10.20", "x-tenant": "acme" } })],
        ["i2 blocked", () => new Request("http://localhost/i2/items/42", { headers: { "x-ip": "203.0.113.5", "x-tenant": "acme" } })],
        ["i2 missing ip", () => new Request("http://localhost/i2/items/42", { headers: { "x-tenant": "acme" } })],
        ["i3 allowed", () => new Request("http://localhost/i3/doc", { headers: { "x-ip": "8.8.8.8" } })],
        ["i3 thrown 451", () => new Request("http://localhost/i3/doc", { headers: { "x-ip": "1.2.3.4" } })],
        ["i4 allowed", () => new Request("http://localhost/i4/check", { headers: { "x-ip": "8.8.8.8" } })],
        ["i4 async denied", () => new Request("http://localhost/i4/check", { headers: { "x-ip": "1.2.3.4" } })],
        ["i5 denied", () => new Request("http://localhost/i5/secret", { headers: { "x-ip": "1.2.3.4" } })],
        ["i5 bypassed", () => new Request("http://localhost/i5/secret", { headers: { "x-ip": "1.2.3.4", "x-bypass": "1" } })],
        ["i5 missing ip", () => new Request("http://localhost/i5/secret")],
        ["i6 undefined onError", () => new Request("http://localhost/i6/open", { headers: { "x-ip": "1.2.3.4" } })],
      ];

      const normHeaders = (r: Response) => {
        const entries = [...r.headers.entries()]
          .filter(([k]) => k !== "content-type")
          .sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
        const ct = (r.headers.get("content-type") ?? "text/plain")
          .toLowerCase()
          .replace(/;\s*charset=utf-8/i, "");
        return [...entries, ["content-type", ct]];
      };
      for (const [label, mkReq] of cases) {
        const hRes = await honoApp.fetch(mkReq());
        const pRes = await pyrisApp.fetch(mkReq());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(normHeaders(pRes), `${label} headers`).toEqual(normHeaders(hRes));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("official secureHeaders() with CSP NONCE + report-only + outer preset + combine except() Zero-Context AOT matches Hono 100%", async () => {
    const dir = mkdtempSync(new URL("./dist/csp-nonce-", import.meta.url).pathname);
    try {
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.pyris.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { secureHeaders, NONCE, NONCE as myNonce } from "hono/secure-headers";
import { except } from "hono/combine";

const app = new Hono();

// 1. Standard CSP with NONCE in multiple directives (scriptSrc + styleSrc)
app.use(
  "/s1/*",
  secureHeaders({
    contentSecurityPolicy: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", NONCE],
      styleSrc: [NONCE, "https://fonts.googleapis.com"],
      upgradeInsecureRequests: [],
    },
  }),
);
app.get("/s1/page", (c) => {
  const n = c.get("secureHeadersNonce");
  return c.html(\`<script nonce="\${n}">ok()</script>\`);
});

// 2. Both contentSecurityPolicy and contentSecurityPolicyReportOnly with aliased NONCE sharing the same per-request nonce
app.use(
  "/s2/*",
  secureHeaders({
    contentSecurityPolicy: {
      scriptSrc: [NONCE],
    },
    contentSecurityPolicyReportOnly: {
      styleSrc: ["'self'", myNonce],
      defaultSrc: "'self'",
    },
    xFrameOptions: "DENY",
    removePoweredBy: false,
  }),
);
app.get("/s2/dual", (c) => c.json({ nonce: c.get("secureHeadersNonce") }));

// 3. Outer middleware pre-sets secureHeadersNonce -> reused verbatim in CSP header & handler
app.use("/s3/*", async (c, next) => {
  c.set("secureHeadersNonce", "preset-nonce-123");
  await next();
});
app.use(
  "/s3/*",
  secureHeaders({
    contentSecurityPolicy: {
      scriptSrc: ["'self'", NONCE],
    },
  }),
);
app.get("/s3/preset", (c) => c.text(\`n=\${c.get("secureHeadersNonce")}\`));

// 4. hono/combine except() wrapping secureHeaders with NONCE
app.use(
  "/s4/*",
  except(
    (c) => c.req.header("x-no-csp") === "1",
    secureHeaders({
      contentSecurityPolicy: {
        scriptSrc: [NONCE],
      },
    }),
  ),
);
app.get("/s4/cond", (c) => c.json({ nonce: c.get("secureHeadersNonce") ?? null }));

export default app;
`,
      );

      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const res = Bun.spawnSync([bin, "build", entry, "--fail-on-fallback", "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain('"hono/secure-headers"');
      expect(code).not.toContain('"hono/combine"');

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const nonceRe = /^[A-Za-z0-9+/]{22}==$/;

      // 1. /s1/page: random 16-byte base64 nonce, shared across script-src, style-src, and body, unique per request
      const s1a = await pyrisApp.fetch(new Request("http://localhost/s1/page"));
      const s1b = await pyrisApp.fetch(new Request("http://localhost/s1/page"));
      const h1 = await honoApp.fetch(new Request("http://localhost/s1/page"));
      expect(s1a.status).toBe(200);
      const bodyA = await s1a.text();
      const bodyB = await s1b.text();
      const mA = bodyA.match(/nonce="([^"]+)"/);
      const mB = bodyB.match(/nonce="([^"]+)"/);
      expect(mA).not.toBeNull();
      expect(mB).not.toBeNull();
      const nA = mA![1];
      const nB = mB![1];
      expect(nA).toMatch(nonceRe);
      expect(nB).toMatch(nonceRe);
      expect(nA).not.toBe(nB);
      expect(s1a.headers.get("content-security-policy")).toBe(
        `default-src 'self'; script-src 'self' 'nonce-${nA}'; style-src 'nonce-${nA}' https://fonts.googleapis.com; upgrade-insecure-requests`,
      );
      expect(s1a.headers.get("x-content-type-options")).toBe(h1.headers.get("x-content-type-options"));
      expect(s1a.headers.get("x-frame-options")).toBe(h1.headers.get("x-frame-options"));

      // 1b. HEAD /s1/page: empty body + CSP header with valid nonce
      const s1Head = await pyrisApp.fetch(new Request("http://localhost/s1/page", { method: "HEAD" }));
      expect(s1Head.status).toBe(200);
      expect(await s1Head.text()).toBe("");
      expect(s1Head.headers.get("content-security-policy")).toMatch(
        /^default-src 'self'; script-src 'self' 'nonce-[A-Za-z0-9+/]{22}=='; style-src 'nonce-[A-Za-z0-9+/]{22}==' https:\/\/fonts\.googleapis\.com; upgrade-insecure-requests$/,
      );

      // 1c. 404 under /s1/missing: 404 + CSP header with valid nonce
      const s1Nf = await pyrisApp.fetch(new Request("http://localhost/s1/missing"));
      const h1Nf = await honoApp.fetch(new Request("http://localhost/s1/missing"));
      expect(s1Nf.status).toBe(h1Nf.status);
      expect(await s1Nf.text()).toBe(await h1Nf.text());
      expect(s1Nf.headers.get("content-security-policy")).toMatch(
        /^default-src 'self'; script-src 'self' 'nonce-[A-Za-z0-9+/]{22}=='; style-src 'nonce-[A-Za-z0-9+/]{22}==' https:\/\/fonts\.googleapis\.com; upgrade-insecure-requests$/,
      );

      // 2. /s2/dual: CSP and CSP-Report-Only share the exact same nonce as JSON body
      const s2 = await pyrisApp.fetch(new Request("http://localhost/s2/dual"));
      const h2 = await honoApp.fetch(new Request("http://localhost/s2/dual"));
      expect(s2.status).toBe(200);
      const { nonce: n2 } = (await s2.json()) as { nonce: string };
      expect(n2).toMatch(nonceRe);
      expect(s2.headers.get("content-security-policy")).toBe(`script-src 'nonce-${n2}'`);
      expect(s2.headers.get("content-security-policy-report-only")).toBe(
        `style-src 'self' 'nonce-${n2}'; default-src 'self'`,
      );
      expect(s2.headers.get("x-frame-options")).toBe(h2.headers.get("x-frame-options"));

      // 3. /s3/preset: deterministic 100% differential parity with Hono!
      const s3 = await pyrisApp.fetch(new Request("http://localhost/s3/preset"));
      const h3 = await honoApp.fetch(new Request("http://localhost/s3/preset"));
      expect(s3.status).toBe(h3.status);
      expect(await s3.text()).toBe(await h3.text());
      expect(s3.headers.get("content-security-policy")).toBe(h3.headers.get("content-security-policy"));
      expect(s3.headers.get("content-security-policy")).toBe("script-src 'self' 'nonce-preset-nonce-123'");

      // 4. /s4/cond: except() bypassed vs enforced
      const s4Skip = await pyrisApp.fetch(
        new Request("http://localhost/s4/cond", { headers: { "x-no-csp": "1" } }),
      );
      const h4Skip = await honoApp.fetch(
        new Request("http://localhost/s4/cond", { headers: { "x-no-csp": "1" } }),
      );
      expect(s4Skip.status).toBe(h4Skip.status);
      expect(await s4Skip.text()).toBe(await h4Skip.text());
      expect(s4Skip.headers.get("content-security-policy")).toBeNull();
      expect(s4Skip.headers.get("x-frame-options")).toBeNull();

      const s4Run = await pyrisApp.fetch(new Request("http://localhost/s4/cond"));
      expect(s4Run.status).toBe(200);
      const { nonce: n4 } = (await s4Run.json()) as { nonce: string };
      expect(n4).toMatch(nonceRe);
      expect(s4Run.headers.get("content-security-policy")).toBe(`script-src 'nonce-${n4}'`);
      expect(s4Run.headers.get("x-frame-options")).toBe("SAMEORIGIN");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("official secureHeaders() with dynamic CSP directive callbacks (c, directive) + NONCE mix + report-only + combine except() Zero-Context AOT matches Hono 100%", async () => {
    const dir = mkdtempSync(new URL("./dist/csp-cb-", import.meta.url).pathname);
    try {
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.pyris.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { secureHeaders, NONCE } from "hono/secure-headers";
import { except } from "hono/combine";

function formatOrigin(tenant: string, directive: string): string {
  return "https://" + tenant + "." + directive + ".example.com";
}

const app = new Hono();

// 1. Dynamic (c) & (c, directive) callbacks with outer c.set(), param, header, query, null/undefined, and report-only
app.use("/c1/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "pub");
  await next();
});
app.use("/c1/*", secureHeaders({
  contentSecurityPolicy: {
    defaultSrc: (c, directive) => formatOrigin(c.get("tenant") as string, directive),
    scriptSrc: [
      "'self'",
      (c) => (c.req.query("extra") ? "https://cdn-" + c.req.query("extra") + ".example.com" : (undefined as unknown as string)),
    ],
    connectSrc: [
      "'self'",
      function (c, d) {
        const id = c.req.param("id") ?? "none";
        return "https://api.example.com/" + d + "/" + id;
      },
    ],
  },
  contentSecurityPolicyReportOnly: {
    imgSrc: ["'self'", (c) => "https://img-" + (c.get("tenant") as string) + ".example.com"],
  },
}));
app.get("/c1/:id", (c) => c.json({ id: c.req.param("id"), tenant: c.get("tenant") }));

// 2. Mix NONCE + custom block-body callback + 0-arg callback + outer preset secureHeadersNonce
app.use("/c2/*", async (c, next) => {
  c.set("secureHeadersNonce", "fixed-99");
  await next();
});
app.use("/c2/*", secureHeaders({
  contentSecurityPolicy: {
    scriptSrc: [
      "'self'",
      NONCE,
      (c, dir) => {
        const tag = c.req.header("x-tag") ?? "v1";
        return "https://" + dir + "-" + tag + ".example.com";
      },
    ],
    styleSrc: [() => "'unsafe-inline'"],
  },
}));
app.get("/c2/mix", (c) => c.text("n=" + c.get("secureHeadersNonce")));

// 3. Wrapped in hono/combine except()
app.use(
  "/c3/*",
  except(
    (c) => c.req.header("x-skip") === "1",
    secureHeaders({
      contentSecurityPolicy: {
        defaultSrc: ["'none'", (c) => "https://" + (c.req.header("x-host") ?? "default") + ".example.com"],
      },
    }),
  ),
);
app.get("/c3/cond", (c) => c.text("ok"));

// 4. 404 route under dynamic CSP callback
app.use("/c4/*", secureHeaders({
  contentSecurityPolicy: {
    defaultSrc: [(c) => "https://" + (c.req.header("x-nf") ?? "nf") + ".example.com"],
  },
}));
app.get("/c4/exists", (c) => c.text("exists"));

export default app;
`,
      );

      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const build = Bun.spawnSync(
        [bin, "build", entry, "-o", out, "--fail-on-fallback"],
        { stdout: "pipe", stderr: "pipe" },
      );
      expect(build.exitCode, build.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/secure-headers");
      expect(code).not.toContain("hono/combine");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(
          pRes.headers.get("content-security-policy"),
          `${label} csp`,
        ).toBe(hRes.headers.get("content-security-policy"));
        expect(
          pRes.headers.get("content-security-policy-report-only"),
          `${label} csp-ro`,
        ).toBe(hRes.headers.get("content-security-policy-report-only"));
        expect(
          pRes.headers.get("x-frame-options"),
          `${label} x-frame-options`,
        ).toBe(hRes.headers.get("x-frame-options"));
      };

      await check(
        "c1 with extra",
        new Request("http://localhost/c1/42?extra=eu", { headers: { "x-tenant": "acme" } }),
      );
      await check(
        "c1 without extra (undefined coercion)",
        new Request("http://localhost/c1/7"),
      );
      await check(
        "c2 mix NONCE + block + 0-arg",
        new Request("http://localhost/c2/mix", { headers: { "x-tag": "beta" } }),
      );
      await check(
        "c3 except skipped",
        new Request("http://localhost/c3/cond", { headers: { "x-skip": "1", "x-host": "a" } }),
      );
      await check(
        "c3 except enforced",
        new Request("http://localhost/c3/cond", { headers: { "x-host": "prod" } }),
      );
      await check(
        "c4 404 under dynamic CSP",
        new Request("http://localhost/c4/missing", { headers: { "x-nf": "edge" } }),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("global ipRestriction/secureHeaders NONCE combined with scoped logger on 404 preserves full guard & CSP parity with Hono v5", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = `${import.meta.dir}/dist/c112-disjoint-404-global-guard`;
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.compiled.js`;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { ipRestriction } from "hono/ip-restriction";
import { logger } from "hono/logger";

async function lookupReason(addr: string) {
  return "blocked:" + addr;
}

const app = new Hono();
app.use(
  "*",
  ipRestriction(
    (c) => ({ remote: { address: c.req.header("x-ip") ?? "" } }),
    { denyList: ["1.2.3.4"] },
    async (remote, c) => c.text(await lookupReason(remote.addr), 403),
  ),
);
app.use("/api/*", logger(() => {}));

export default app;
`,
      );

      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const build = Bun.spawnSync([bin, "build", entry, "-o", out], {
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(build.exitCode, build.stderr.toString()).toBe(0);

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check(
        "denied IP on /api/missing must return 403 (never silently drop global ipRestriction)",
        new Request("http://localhost/api/missing", { headers: { "x-ip": "1.2.3.4" } }),
      );
      await check(
        "denied IP on /missing must return 403",
        new Request("http://localhost/missing", { headers: { "x-ip": "1.2.3.4" } }),
      );
      await check(
        "allowed IP on /api/missing returns 404",
        new Request("http://localhost/api/missing", { headers: { "x-ip": "5.6.7.8" } }),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("etag({ generateDigest }) custom sync/async/named/method/undefined callbacks + weak + retainedHeaders + combine except() fuse Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = `${import.meta.dir}/dist/c113-etag-generate-digest`;
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.compiled.js`;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { etag } from "hono/etag";
import { except } from "hono/combine";

function fnv1aDigest(body: Uint8Array): ArrayBuffer {
  let h = 2166136261;
  for (let i = 0; i < body.length; i++) {
    h ^= body[i];
    h = Math.imul(h, 16777619);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, h >>> 0, false);
  return out.buffer;
}

const app = new Hono();

// 1. Async Web Crypto SHA-256 arrow
app.use(
  "/sha256/*",
  etag({
    generateDigest: (body) => crypto.subtle.digest("SHA-256", body),
  }),
);
app.get("/sha256/hello", (c) => c.text("hello-sha256"));
app.post("/sha256/hello", (c) => c.text("posted"));

// 2. Named sync function + weak + retainedHeaders
app.use(
  "/fnv/*",
  etag({
    weak: true,
    retainedHeaders: ["etag", "x-custom"],
    generateDigest: fnv1aDigest,
  }),
);
app.get("/fnv/data", (c) => {
  c.header("x-custom", "keep-me");
  c.header("x-drop", "drop-me");
  return c.json({ ok: true, n: 42 });
});

// 3. Method shorthand + hono/combine except()
app.use(
  "/cond/*",
  except(
    (c) => c.req.header("x-no-etag") === "1",
    etag({
      generateDigest(body) {
        return fnv1aDigest(body);
      },
    }),
  ),
);
app.get("/cond/item", (c) => c.text("conditional-body"));

// 4. Explicit undefined -> default SHA-1
app.use("/def/*", etag({ generateDigest: undefined }));
app.get("/def/ok", (c) => c.text("default-sha1"));

// 5. Null-returning generator -> omits ETag
app.use("/null/*", etag({ generateDigest: () => null as unknown as ArrayBuffer }));
app.get("/null/ok", (c) => c.text("no-etag-body"));

export default app;
`,
      );

      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const build = Bun.spawnSync(
        [bin, "build", entry, "-o", out, "--fail-on-fallback"],
        { stdout: "pipe", stderr: "pipe" },
      );
      expect(build.exitCode, build.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/etag");
      expect(code).not.toContain("hono/combine");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(pRes.headers.get("etag"), `${label} etag`).toBe(hRes.headers.get("etag"));
        expect(pRes.headers.get("x-custom"), `${label} x-custom`).toBe(hRes.headers.get("x-custom"));
        expect(pRes.headers.get("x-drop"), `${label} x-drop`).toBe(hRes.headers.get("x-drop"));
        return pRes.headers.get("etag");
      };

      const shaTag = await check("sha256 GET", new Request("http://localhost/sha256/hello"));
      expect(shaTag).toBeTruthy();
      expect(shaTag!.length).toBe(66); // 64 hex chars + quotes
      await check(
        "sha256 304 match",
        new Request("http://localhost/sha256/hello", { headers: { "if-none-match": shaTag! } }),
      );
      await check(
        "sha256 200 mismatch",
        new Request("http://localhost/sha256/hello", { headers: { "if-none-match": "\"wrong\"" } }),
      );
      await check("sha256 HEAD", new Request("http://localhost/sha256/hello", { method: "HEAD" }));
      await check("sha256 POST", new Request("http://localhost/sha256/hello", { method: "POST" }));

      const fnvTag = await check("fnv weak GET", new Request("http://localhost/fnv/data"));
      expect(fnvTag?.startsWith("W/\"")).toBe(true);
      await check(
        "fnv weak 304 retains x-custom",
        new Request("http://localhost/fnv/data", { headers: { "if-none-match": fnvTag! } }),
      );

      await check(
        "cond except skipped",
        new Request("http://localhost/cond/item", { headers: { "x-no-etag": "1" } }),
      );
      const condTag = await check("cond except enforced", new Request("http://localhost/cond/item"));
      expect(condTag).toBeTruthy();

      const defTag = await check("def undefined -> sha1", new Request("http://localhost/def/ok"));
      expect(defTag?.length).toBe(42); // 40 hex chars + quotes

      const nullTag = await check("null generator omits etag", new Request("http://localhost/null/ok"));
      expect(nullTag).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("languageDetector({ convertDetectedLanguage }) custom arrow/named/method/undefined callbacks + const options + throw recovery + combine except() fuse Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync } = await import("node:fs");
    const dir = `${import.meta.dir}/dist/c114-lang-convert`;
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.compiled.js`;
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { languageDetector } from "hono/language";
import { except } from "hono/combine";

const SUPPORTED = ["en", "ja", "fr"] as const;
const FALLBACK = "en";
const ORDER = ["path", "querystring", "header"] as const;

function mapAlias(lang: string): string {
  if (lang === "boom") throw new Error("bad locale");
  if (lang === "jp") return "ja";
  if (lang === "us") return "en";
  return lang.replace("_", "-");
}

const app = new Hono();

// 1. Inline arrow + const supportedLanguages/fallbackLanguage + default cookie cache
app.use(
  "/arrow/*",
  languageDetector({
    supportedLanguages: SUPPORTED as unknown as string[],
    fallbackLanguage: FALLBACK,
    convertDetectedLanguage: (lang) => lang.replace("_", "-"),
  }),
);
app.get("/arrow/hi", (c) => c.json({ lang: c.get("language") }));

// 2. Named helper (with throw recovery) + path/query/header order + caches: false
app.use(
  "/named/*",
  languageDetector({
    supportedLanguages: ["en", "ja", "fr"],
    fallbackLanguage: "en",
    order: ORDER as unknown as ("path" | "querystring" | "header")[],
    lookupFromPathIndex: 1,
    caches: false,
    convertDetectedLanguage: mapAlias,
  }),
);
app.get("/named/:seg/hi", (c) => c.json({ lang: c.get("language") }));

// 3. Method shorthand + ignoreCase: false + combine except()
app.use(
  "/method/*",
  except(
    (c) => c.req.header("x-skip-lang") === "1",
    languageDetector({
      supportedLanguages: ["en", "ja", "fr"],
      fallbackLanguage: "en",
      ignoreCase: false,
      caches: false,
      convertDetectedLanguage(lang) {
        return mapAlias(lang);
      },
    }),
  ),
);
app.get("/method/hi", (c) => c.json({ lang: c.get("language") ?? null }));

// 4. Explicit undefined -> default normalization
app.use(
  "/undef/*",
  languageDetector({
    supportedLanguages: ["en", "ja"],
    fallbackLanguage: "en",
    caches: false,
    convertDetectedLanguage: undefined,
  }),
);
app.get("/undef/hi", (c) => c.json({ lang: c.get("language") }));

export default app;
`,
      );

      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const build = Bun.spawnSync(
        [bin, "build", entry, "-o", out, "--fail-on-fallback"],
        { stdout: "pipe", stderr: "pipe" },
      );
      expect(build.exitCode, build.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/language");
      expect(code).not.toContain("hono/combine");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(pRes.headers.get("set-cookie"), `${label} set-cookie`).toBe(
          hRes.headers.get("set-cookie"),
        );
      };

      await check("arrow query ja_JP -> ja + cookie", new Request("http://localhost/arrow/hi?lang=ja_JP"));
      await check("arrow header fr_CA -> fr + cookie", new Request("http://localhost/arrow/hi", { headers: { "accept-language": "fr_CA,en;q=0.5" } }));
      await check("arrow cookie ja_JP -> ja", new Request("http://localhost/arrow/hi", { headers: { cookie: "language=ja_JP" } }));
      await check("arrow unsupported fallback en (no cookie)", new Request("http://localhost/arrow/hi?lang=de_DE"));

      await check("named path jp -> ja", new Request("http://localhost/named/jp/hi"));
      await check("named path boom throws -> falls through to query us -> en", new Request("http://localhost/named/boom/hi?lang=us"));
      await check("named path boom + header fr_CA -> fr", new Request("http://localhost/named/boom/hi", { headers: { "accept-language": "fr_CA" } }));
      await check("named all fail -> fallback en", new Request("http://localhost/named/boom/hi?lang=boom"));

      await check("method except skipped -> null", new Request("http://localhost/method/hi?lang=jp", { headers: { "x-skip-lang": "1" } }));
      await check("method enforced jp -> ja", new Request("http://localhost/method/hi?lang=jp"));
      await check("method ignoreCase false JP != ja -> fallback en", new Request("http://localhost/method/hi?lang=JA"));

      await check("undef ja-JP -> ja", new Request("http://localhost/undef/hi?lang=ja-JP"));
      await check("undef ja_JP not converted -> en", new Request("http://localhost/undef/hi?lang=ja_JP"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 115: hono/jwk dynamic keys(c) & jwks_uri(c) callbacks match Hono v5", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/jwk-dynamic-cb", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    mkdirSync(dir, { recursive: true });

    // Generate two real ES256 keypairs for multi-tenant & JWKS endpoint verification
    const kpA = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const kpB = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const pubA = { ...(await crypto.subtle.exportKey("jwk", kpA.publicKey)), kid: "kid-a", alg: "ES256" };
    const pubB = { ...(await crypto.subtle.exportKey("jwk", kpB.publicKey)), kid: "kid-b", alg: "ES256" };

    const b64u = (buf: Uint8Array) =>
      Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const signEs256 = async (priv: CryptoKey, kid: string, payload: Record<string, unknown>) => {
      const te = new TextEncoder();
      const h = b64u(te.encode(JSON.stringify({ alg: "ES256", typ: "JWT", kid })));
      const p = b64u(te.encode(JSON.stringify(payload)));
      const sig = new Uint8Array(
        await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, priv, te.encode(`${h}.${p}`)),
      );
      return `${h}.${p}.${b64u(sig)}`;
    };

    const now = Math.floor(Date.now() / 1000);
    const tokA = await signEs256(kpA.privateKey, "kid-a", { sub: "alice", tenant: "a", iat: now - 5, exp: now + 300 });
    const tokB = await signEs256(kpB.privateKey, "kid-b", { sub: "bob", tenant: "b", iat: now - 5, exp: now + 300 });

    const jwksServer = Bun.serve({
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/a/.well-known/jwks.json") {
          return Response.json({ keys: [pubA] });
        }
        if (url.pathname === "/b/.well-known/jwks.json") {
          return Response.json({ keys: [pubB] });
        }
        return new Response("not found", { status: 404 });
      },
    });
    const jwksBase = `http://127.0.0.1:${jwksServer.port}`;

    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { jwk } from "hono/jwk";
import { some } from "hono/combine";

const KEY_A = ${JSON.stringify(pubA)};
const KEY_B = ${JSON.stringify(pubB)};
const JWKS_BASE = ${JSON.stringify(jwksBase)};

function getTenantKeys(tenant: string | undefined) {
  if (tenant === "boom-err") throw new Error("key store down");
  if (tenant === "boom-type") throw new TypeError("bad key");
  return tenant === "b" ? [KEY_B] : [KEY_A];
}

const app = new Hono<{ Variables: { tenant: string; jwtPayload?: { sub: string } } }>();

// 1. Sync arrow keys(c) using header + module-scope helper (including Error vs TypeError parity)
app.use(
  "/sync-keys/*",
  jwk({
    keys: (c) => getTenantKeys(c.req.header("x-tenant")),
    alg: ["ES256"],
  }),
);
app.get("/sync-keys/me", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

// 2. Async arrow keys(c) using c.get("tenant") from prior middleware + allow_anon
app.use("/async-keys/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "a");
  await next();
});
app.use(
  "/async-keys/*",
  jwk({
    keys: async (c) => {
      const t = c.get("tenant");
      return await Promise.resolve(getTenantKeys(t));
    },
    alg: ["ES256"],
    allow_anon: true,
  }),
);
app.get("/async-keys/me", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? "anon" }));

// 3. Dynamic jwks_uri(c) async method shorthand
app.use(
  "/dyn-uri/*",
  jwk({
    async jwks_uri(c) {
      const t = c.req.header("x-tenant") ?? "a";
      return JWKS_BASE + "/" + t + "/.well-known/jwks.json";
    },
    alg: ["ES256"],
  }),
);
app.get("/dyn-uri/me", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

// 4. combine some() with dynamic keys(c) and jwks_uri(c)
app.use(
  "/some/*",
  some(
    jwk({ keys: () => [KEY_A], alg: ["ES256"] }),
    jwk({ jwks_uri: (c) => JWKS_BASE + "/" + (c.req.header("x-tenant") ?? "b") + "/.well-known/jwks.json", alg: ["ES256"] }),
  ),
);
app.get("/some/me", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

export default app;
`,
      );

      const bin = `${import.meta.dir}/../../target/debug/pyris`;
      const build = Bun.spawnSync(
        [bin, "build", entry, "-o", out, "--fail-on-fallback"],
        { stdout: "pipe", stderr: "pipe" },
      );
      expect(build.exitCode, build.stderr.toString()).toBe(0);
      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/jwk");
      expect(code).not.toContain("hono/combine");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(pRes.headers.get("www-authenticate"), `${label} www-authenticate`).toBe(
          hRes.headers.get("www-authenticate"),
        );
      };

      await check("sync-keys tenant a valid", new Request("http://localhost/sync-keys/me", { headers: { authorization: `Bearer ${tokA}`, "x-tenant": "a" } }));
      await check("sync-keys tenant b valid", new Request("http://localhost/sync-keys/me", { headers: { authorization: `Bearer ${tokB}`, "x-tenant": "b" } }));
      await check("sync-keys wrong tenant -> 401", new Request("http://localhost/sync-keys/me", { headers: { authorization: `Bearer ${tokA}`, "x-tenant": "b" } }));
      await check("sync-keys no token -> 401", new Request("http://localhost/sync-keys/me"));
      await check("sync-keys plain Error -> 500 onError", new Request("http://localhost/sync-keys/me", { headers: { authorization: `Bearer ${tokA}`, "x-tenant": "boom-err" } }));
      await check("sync-keys TypeError -> 401", new Request("http://localhost/sync-keys/me", { headers: { authorization: `Bearer ${tokA}`, "x-tenant": "boom-type" } }));

      await check("async-keys anon (no token, even with boom-err header)", new Request("http://localhost/async-keys/me", { headers: { "x-tenant": "boom-err" } }));
      await check("async-keys tenant b valid", new Request("http://localhost/async-keys/me", { headers: { authorization: `Bearer ${tokB}`, "x-tenant": "b" } }));
      await check("async-keys tenant a with tokB -> 401", new Request("http://localhost/async-keys/me", { headers: { authorization: `Bearer ${tokB}`, "x-tenant": "a" } }));

      await check("dyn-uri tenant a valid", new Request("http://localhost/dyn-uri/me", { headers: { authorization: `Bearer ${tokA}`, "x-tenant": "a" } }));
      await check("dyn-uri tenant b valid", new Request("http://localhost/dyn-uri/me", { headers: { authorization: `Bearer ${tokB}`, "x-tenant": "b" } }));
      await check("dyn-uri mismatch -> 401", new Request("http://localhost/dyn-uri/me", { headers: { authorization: `Bearer ${tokA}`, "x-tenant": "b" } }));

      await check("some first branch (tokA)", new Request("http://localhost/some/me", { headers: { authorization: `Bearer ${tokA}` } }));
      await check("some second branch (tokB via jwks_uri)", new Request("http://localhost/some/me", { headers: { authorization: `Bearer ${tokB}`, "x-tenant": "b" } }));
      await check("some both fail -> 401", new Request("http://localhost/some/me", { headers: { authorization: `Bearer ${tokB}`, "x-tenant": "a" } }));
    } finally {
      jwksServer.stop(true);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses appendTrailingSlash({ skip }) callbacks (arrow, named fn, method shorthand, except(), alwaysRedirect, onError, undefined) Zero-Context with live Hono parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/append-trailing-slash-skip-parity", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/debug/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { appendTrailingSlash } from "hono/trailing-slash";
import { except } from "hono/combine";

function shouldSkipAlways(path: string): boolean {
  if (path === "/always/boom") throw new Error("skip-boom");
  return path.endsWith(".json");
}

const app = new Hono();

app.onError((err, c) => c.text("err:" + err.message, 500));

// 1. Default (alwaysRedirect: false) with inline arrow skip
app.use("/docs/*", appendTrailingSlash({ skip: (path) => path.includes(".") }));
app.get("/docs/guide/", (c) => c.text("guide"));

// 2. alwaysRedirect: true with named function identifier (including throw -> onError)
app.use("/always/*", appendTrailingSlash({ alwaysRedirect: true, skip: shouldSkipAlways }));
app.get("/always/*", (c) => c.text("always:" + c.req.path));

// 3. Object method shorthand + hono/combine except()
app.use(
  "/comb/*",
  except(
    (c) => c.req.header("x-no-slash") === "1",
    appendTrailingSlash({
      skip(path) {
        return path.endsWith(".xml");
      },
    }),
  ),
);
app.get("/comb/feed/", (c) => c.text("feed"));

// 4. Explicit undefined options
app.use("/undef/*", appendTrailingSlash({ alwaysRedirect: undefined, skip: undefined }));
app.get("/undef/page/", (c) => c.text("undef-page"));

export default app;
`,
      );

      const res = Bun.spawnSync([bin, "build", entry, "-o", out, "--fail-on-fallback"], {
        stderr: "pipe",
        stdout: "pipe",
      });
      if (res.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${res.stdout.toString()}\n${res.stderr.toString()}`,
        );
      }

      const code = readFileSync(out, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/trailing-slash");
      expect(code).not.toContain("hono/combine");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("location"), `${label} location`).toBe(hRes.headers.get("location"));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      await check("docs 404 redirect", new Request("http://localhost/docs/guide"));
      await check("docs 404 redirect with query", new Request("http://localhost/docs/guide?v=1"));
      await check("docs 404 HEAD redirect", new Request("http://localhost/docs/guide", { method: "HEAD" }));
      await check("docs POST no redirect", new Request("http://localhost/docs/guide", { method: "POST" }));
      await check("docs skip dot file", new Request("http://localhost/docs/favicon.ico"));
      await check("docs matched trailing slash", new Request("http://localhost/docs/guide/"));

      await check("always redirect", new Request("http://localhost/always/page"));
      await check("always redirect with query", new Request("http://localhost/always/page?x=2"));
      await check("always skip .json", new Request("http://localhost/always/data.json"));
      await check("always already has slash", new Request("http://localhost/always/page/"));
      await check("always skip throws -> onError", new Request("http://localhost/always/boom"));

      await check("comb redirect", new Request("http://localhost/comb/feed"));
      await check("comb skip .xml", new Request("http://localhost/comb/feed.xml"));
      await check("comb except bypass", new Request("http://localhost/comb/feed", { headers: { "x-no-slash": "1" } }));

      await check("undef redirect", new Request("http://localhost/undef/page"));
      await check("undef dot not skipped", new Request("http://localhost/undef/file.txt"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
