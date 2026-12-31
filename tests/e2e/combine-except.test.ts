import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";

describe("hono/combine except() predicate, mixed-condition, dynamic-overlap & multi-guard Zero-Context parity", () => {
  test("compiles with --fail-on-fallback and matches live Hono v5 across all branches", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-except-", import.meta.url).pathname);
    try {
      const appSrc = `
import { Hono } from "hono";
import { except, some } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { csrf } from "hono/csrf";

const app = new Hono();

// 1. Predicate function except((c) => c.req.method === "GET", bearerAuth)
app.use("/cond/*", except((c) => c.req.method === "GET", bearerAuth({ token: "sec1" })));
app.get("/cond/read", (c) => c.text("read"));
app.post("/cond/write", (c) => c.text("write"));

// 2. Mixed array [string path, predicate fn]
app.use(
  "/mix/*",
  except(["/mix/public/*", (c) => c.req.header("x-internal") === "1"], bearerAuth({ token: "sec2" }))
);
app.get("/mix/public", (c) => c.text("pub-root"));
app.get("/mix/public/info", (c) => c.text("pub-sub"));
app.get("/mix/private", (c) => c.text("priv"));

// 3. String path except overlapping a dynamic route /dyn/:section/item
app.use("/dyn/*", except("/dyn/public/*", bearerAuth({ token: "sec3" })));
app.get("/dyn/:section/item", (c) => c.json({ section: c.req.param("section") }));

// 4. Multi-guard except(pred, bearerAuth, csrf)
app.use(
  "/multi/*",
  except(
    (c) => c.req.header("x-bypass") === "yes",
    bearerAuth({ token: "sec4" }),
    csrf({ origin: "https://trusted.example" })
  )
);
app.post("/multi/act", (c) => c.text("acted"));

// 5. Nested some() inside predicate except
app.use(
  "/nested/*",
  except(
    (c) => c.req.method === "GET",
    some(bearerAuth({ token: "sec5" }), basicAuth({ username: "u", password: "p" }))
  )
);
app.get("/nested/open", (c) => c.text("open"));
app.post("/nested/lock", (c) => c.text("lock"));

export default app;
`;
      const appPath = `${dir}/app.ts`;
      const outJsPath = `${dir}/app.compiled.js`;
      writeFileSync(appPath, appSrc);

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const buildProc = Bun.spawnSync(
        [pyrisBin, "build", appPath, "--fail-on-fallback", "-o", outJsPath],
        { cwd: process.cwd() },
      );
      if (buildProc.exitCode !== 0) {
        throw new Error(`pyris build --fail-on-fallback failed:\n${buildProc.stdout.toString()}\n${buildProc.stderr.toString()}`);
      }

      const honoMod = await import(`${appPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outJsPath}?t=${Date.now()}`);
      const basicHeader = `Basic ${Buffer.from("u:p").toString("base64")}`;

      const cases: [string, Request][] = [
        ["cond-get-bypass", new Request("http://localhost/cond/read")],
        ["cond-post-unauth", new Request("http://localhost/cond/write", { method: "POST" })],
        ["cond-post-auth", new Request("http://localhost/cond/write", { method: "POST", headers: { authorization: "Bearer sec1" } })],
        ["mix-pub-root", new Request("http://localhost/mix/public")],
        ["mix-pub-sub", new Request("http://localhost/mix/public/info")],
        ["mix-priv-header-bypass", new Request("http://localhost/mix/private", { headers: { "x-internal": "1" } })],
        ["mix-priv-unauth", new Request("http://localhost/mix/private")],
        ["mix-priv-auth", new Request("http://localhost/mix/private", { headers: { authorization: "Bearer sec2" } })],
        ["dyn-public-bypass", new Request("http://localhost/dyn/public/item")],
        ["dyn-admin-unauth", new Request("http://localhost/dyn/admin/item")],
        ["dyn-admin-auth", new Request("http://localhost/dyn/admin/item", { headers: { authorization: "Bearer sec3" } })],
        ["multi-bypass", new Request("http://localhost/multi/act", { method: "POST", headers: { "x-bypass": "yes", origin: "https://evil.example", "content-type": "application/x-www-form-urlencoded" } })],
        ["multi-fail-first-guard", new Request("http://localhost/multi/act", { method: "POST", headers: { origin: "https://trusted.example", "content-type": "application/x-www-form-urlencoded" } })],
        ["multi-fail-second-guard", new Request("http://localhost/multi/act", { method: "POST", headers: { authorization: "Bearer sec4", origin: "https://evil.example", "content-type": "application/x-www-form-urlencoded" } })],
        ["multi-pass-both", new Request("http://localhost/multi/act", { method: "POST", headers: { authorization: "Bearer sec4", origin: "https://trusted.example", "content-type": "application/x-www-form-urlencoded" } })],
        ["nested-get-bypass", new Request("http://localhost/nested/open")],
        ["nested-post-unauth", new Request("http://localhost/nested/lock", { method: "POST" })],
        ["nested-post-bearer", new Request("http://localhost/nested/lock", { method: "POST", headers: { authorization: "Bearer sec5" } })],
        ["nested-post-basic", new Request("http://localhost/nested/lock", { method: "POST", headers: { authorization: basicHeader } })],
      ];

      for (const [label, req] of cases) {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses except(cond, jwt) and some(bearerAuth, jwt) / some(jwt, bearerAuth) Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-jwt-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;
    const secret = "pyris-combine-jwt-secret-key";

    const src = `
import { Hono } from "hono";
import { except, some } from "hono/combine";
import { jwt } from "hono/jwt";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();

// 1. except(predicate, jwt)
app.use(
  "/j1/*",
  except(
    (c) => c.req.header("x-bypass") === "1",
    jwt({ secret: ${JSON.stringify(secret)}, alg: "HS256" }),
  ),
);
app.get("/j1/data", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

// 2. some(bearerAuth, jwt)
app.use(
  "/j2/*",
  some(
    bearerAuth({ token: "static-tok" }),
    jwt({ secret: ${JSON.stringify(secret)}, alg: "HS256" }),
  ),
);
app.get("/j2/data", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

// 3. some(jwt, bearerAuth) — jwt in non-last branch
app.use(
  "/j3/*",
  some(
    jwt({ secret: ${JSON.stringify(secret)}, alg: "HS256" }),
    bearerAuth({ token: "fallback-tok" }),
  ),
);
app.get("/j3/data", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

// 4. except([path, predicate], jwt)
app.use(
  "/j4/*",
  except(
    ["/j4/open", (c) => c.req.header("x-open") === "1"],
    jwt({ secret: ${JSON.stringify(secret)}, alg: "HS256" }),
  ),
);
app.get("/j4/open", (c) => c.json({ open: true }));
app.get("/j4/priv", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

export default app;
`;

    try {
      writeFileSync(srcPath, src);
      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const build = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "--fail-on-fallback", "-o", outPath],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      if (build.exitCode !== 0) {
        throw new Error(
          `pyris build failed (${build.exitCode}):\n${build.stdout.toString()}\n${build.stderr.toString()}`,
        );
      }
      const code = readFileSync(outPath, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/combine");
      expect(code).not.toContain("hono/jwt");

      const { sign } = await import("hono/jwt");
      const validJwt = await sign(
        { sub: "alice", exp: Math.floor(Date.now() / 1000) + 3600 },
        secret,
        "HS256",
      );

      const honoMod = await import(srcPath);
      const pyrisMod = await import(outPath);

      const cases: Array<[string, string, Record<string, string>?]> = [
        ["j1 no-auth", "/j1/data"],
        ["j1 bypass", "/j1/data", { "x-bypass": "1" }],
        ["j1 valid jwt", "/j1/data", { authorization: `Bearer ${validJwt}` }],
        ["j1 bad jwt", "/j1/data", { authorization: "Bearer bad.tok.sig" }],
        ["j1 malformed", "/j1/data", { authorization: "Token abc" }],
        ["j2 no-auth", "/j2/data"],
        ["j2 static bearer", "/j2/data", { authorization: "Bearer static-tok" }],
        ["j2 valid jwt", "/j2/data", { authorization: `Bearer ${validJwt}` }],
        ["j2 bad jwt", "/j2/data", { authorization: "Bearer bad.tok.sig" }],
        ["j3 no-auth", "/j3/data"],
        ["j3 valid jwt (first branch)", "/j3/data", { authorization: `Bearer ${validJwt}` }],
        ["j3 fallback bearer (second branch)", "/j3/data", { authorization: "Bearer fallback-tok" }],
        ["j3 bad auth", "/j3/data", { authorization: "Bearer nope" }],
        ["j4 open path", "/j4/open"],
        ["j4 priv no-auth", "/j4/priv"],
        ["j4 priv header bypass", "/j4/priv", { "x-open": "1" }],
        ["j4 priv valid jwt", "/j4/priv", { authorization: `Bearer ${validJwt}` }],
      ];

      for (const [label, path, headers] of cases) {
        const req = new Request(`http://localhost${path}`, { headers });
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("www-authenticate"), `${label} www-authenticate`).toBe(
          hRes.headers.get("www-authenticate"),
        );
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Zero-Context AOT fusion for hono/combine with bodyLimit and timeout matches Hono v5", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-bl-to-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.out.js`;
    const src = `
import { Hono } from "hono";
import { except, some } from "hono/combine";
import { bodyLimit } from "hono/body-limit";
import { bearerAuth } from "hono/bearer-auth";
import { timeout } from "hono/timeout";

const app = new Hono();

// 1. except(pred, bodyLimit)
app.use("/bl1/*", except((c) => c.req.header("x-admin") === "1", bodyLimit({ maxSize: 16 })));
app.post("/bl1/upload", async (c) => c.json({ len: (await c.req.text()).length }));

// 2. some(bodyLimit, bearerAuth)
app.use("/bl2/*", some(bodyLimit({ maxSize: 12 }), bearerAuth({ token: "big-upload-key" })));
app.post("/bl2/upload", async (c) => c.json({ len: (await c.req.text()).length }));
app.get("/bl2/ping", (c) => c.json({ pong: true }));

// 3. some(bearerAuth, bodyLimit)
app.use("/bl3/*", some(bearerAuth({ token: "big-upload-key" }), bodyLimit({ maxSize: 12 })));
app.post("/bl3/upload", async (c) => c.json({ len: (await c.req.text()).length }));

// 4. except([path, pred], bodyLimit, bearerAuth)
app.use(
  "/bl4/*",
  except(
    ["/bl4/bulk", (c) => c.req.header("x-bulk") === "1"],
    bodyLimit({ maxSize: 10 }),
    bearerAuth({ token: "k1" }),
  ),
);
app.post("/bl4/bulk", async (c) => c.json({ bulk: (await c.req.text()).length }));
app.post("/bl4/item", async (c) => c.json({ item: (await c.req.text()).length }));

// 5. except(pred, timeout)
app.use("/to1/*", except((c) => c.req.header("x-no-timeout") === "1", timeout(40)));
app.get("/to1/fast", async (c) => {
  await new Promise((r) => setTimeout(r, 5));
  return c.json({ fast: true });
});
app.get("/to1/slow", async (c) => {
  await new Promise((r) => setTimeout(r, 120));
  return c.json({ slow: true });
});

// 6. except([path, pred], timeout)
app.use(
  "/to2/*",
  except(["/to2/batch", (c) => c.req.header("x-slow") === "1"], timeout(40)),
);
app.get("/to2/batch", async (c) => {
  await new Promise((r) => setTimeout(r, 120));
  return c.json({ batch: true });
});
app.get("/to2/work", async (c) => {
  await new Promise((r) => setTimeout(r, 120));
  return c.json({ work: true });
});

export default app;
`;

    try {
      writeFileSync(srcPath, src);
      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const build = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "--fail-on-fallback", "-o", outPath],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      if (build.exitCode !== 0) {
        throw new Error(
          `pyris build failed (${build.exitCode}):\n${build.stdout.toString()}\n${build.stderr.toString()}`,
        );
      }
      const code = readFileSync(outPath, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/combine");
      expect(code).not.toContain("hono/body-limit");
      expect(code).not.toContain("hono/timeout");

      const honoMod = await import(srcPath);
      const pyrisMod = await import(outPath);

      const smallBody = "hello";
      const bigBody = "0123456789abcdefghij"; // 20 bytes

      type Case = {
        label: string;
        method: string;
        path: string;
        headers?: Record<string, string>;
        body?: string;
        streamBody?: string;
      };

      const cases: Case[] = [
        { label: "bl1 small", method: "POST", path: "/bl1/upload", body: smallBody },
        { label: "bl1 big blocked", method: "POST", path: "/bl1/upload", body: bigBody },
        { label: "bl1 big bypass", method: "POST", path: "/bl1/upload", headers: { "x-admin": "1" }, body: bigBody },
        { label: "bl1 stream small", method: "POST", path: "/bl1/upload", streamBody: smallBody },
        { label: "bl1 stream big blocked", method: "POST", path: "/bl1/upload", streamBody: bigBody },
        { label: "bl1 stream big bypass", method: "POST", path: "/bl1/upload", headers: { "x-admin": "1" }, streamBody: bigBody },
        { label: "bl2 small no-auth", method: "POST", path: "/bl2/upload", headers: { "content-length": String(smallBody.length) }, body: smallBody },
        { label: "bl2 big no-auth -> 401", method: "POST", path: "/bl2/upload", headers: { "content-length": String(bigBody.length) }, body: bigBody },
        { label: "bl2 big with bearer (content-length) -> 200", method: "POST", path: "/bl2/upload", headers: { authorization: "Bearer big-upload-key", "content-length": String(bigBody.length) }, body: bigBody },
        { label: "bl2 GET no-body -> 200", method: "GET", path: "/bl2/ping" },
        { label: "bl3 small no-auth -> 200", method: "POST", path: "/bl3/upload", body: smallBody },
        { label: "bl3 big no-auth -> 413", method: "POST", path: "/bl3/upload", body: bigBody },
        { label: "bl3 big with bearer -> 200", method: "POST", path: "/bl3/upload", headers: { authorization: "Bearer big-upload-key" }, body: bigBody },
        { label: "bl4 path bypass", method: "POST", path: "/bl4/bulk", body: bigBody },
        { label: "bl4 pred bypass", method: "POST", path: "/bl4/item", headers: { "x-bulk": "1" }, body: bigBody },
        { label: "bl4 small + auth -> 200", method: "POST", path: "/bl4/item", headers: { authorization: "Bearer k1" }, body: smallBody },
        { label: "bl4 big + auth -> 413", method: "POST", path: "/bl4/item", headers: { authorization: "Bearer k1" }, body: bigBody },
        { label: "bl4 small no-auth -> 401", method: "POST", path: "/bl4/item", body: smallBody },
        { label: "to1 fast", method: "GET", path: "/to1/fast" },
        { label: "to1 slow -> 504", method: "GET", path: "/to1/slow" },
        { label: "to1 slow bypass -> 200", method: "GET", path: "/to1/slow", headers: { "x-no-timeout": "1" } },
        { label: "to2 batch path bypass -> 200", method: "GET", path: "/to2/batch" },
        { label: "to2 work -> 504", method: "GET", path: "/to2/work" },
        { label: "to2 work pred bypass -> 200", method: "GET", path: "/to2/work", headers: { "x-slow": "1" } },
      ];

      const makeReq = (c: Case): Request => {
        if (c.streamBody !== undefined) {
          const bytes = new TextEncoder().encode(c.streamBody);
          const stream = new ReadableStream({
            start(controller) {
              controller.enqueue(bytes);
              controller.close();
            },
          });
          return new Request(`http://localhost${c.path}`, {
            method: c.method,
            headers: c.headers,
            body: stream,
          });
        }
        return new Request(`http://localhost${c.path}`, {
          method: c.method,
          headers: c.headers,
          body: c.body,
        });
      };

      for (const c of cases) {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(makeReq(c)),
          pyrisMod.default.fetch(makeReq(c)),
        ]);
        expect(pRes.status, `${c.label} status`).toBe(hRes.status);
        expect(pRes.headers.get("www-authenticate"), `${c.label} www-authenticate`).toBe(
          hRes.headers.get("www-authenticate"),
        );
        expect(await pRes.text(), `${c.label} body`).toBe(await hRes.text());
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses except(cond, etag) and except(cond, compress) Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-etag-compress-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;

    const bigPayload = "pyris-gzip-payload-".repeat(20); // > 100 bytes
    const src = `
import { Hono } from "hono";
import { except } from "hono/combine";
import { etag } from "hono/etag";
import { compress } from "hono/compress";

const app = new Hono();
const BIG = ${JSON.stringify(bigPayload)};

// 1. Predicate except + etag (sync & async)
app.use("/et1/*", except((c) => c.req.header("x-no-etag") === "1", etag()));
app.get("/et1/sync", (c) => c.text("etag-sync-body"));
app.get("/et1/async", async (c) => {
  await Promise.resolve();
  return c.text("etag-async-body");
});

// 2. Mixed array [path, predicate] + weak etag
app.use(
  "/et2/*",
  except(["/et2/live", (c) => c.req.query("raw") === "1"], etag({ weak: true }))
);
app.get("/et2/live", (c) => c.text("live-no-etag"));
app.get("/et2/cached", (c) => c.text("cached-weak-etag"));

// 3. Predicate except + compress (sync & async)
app.use("/cp1/*", except((c) => c.req.header("x-raw") === "1", compress({ threshold: 100 })));
app.get("/cp1/sync", (c) => c.json({ payload: BIG }));
app.get("/cp1/async", async (c) => {
  await Promise.resolve();
  return c.json({ payload: BIG });
});

// 4. Mixed array [path, predicate] + compress(encoding: "gzip")
app.use(
  "/cp2/*",
  except(["/cp2/stream/*", (c) => c.req.method === "POST"], compress({ encoding: "gzip", threshold: 100 }))
);
app.get("/cp2/stream/data", (c) => c.json({ payload: BIG }));
app.get("/cp2/doc", (c) => c.json({ payload: BIG }));
app.post("/cp2/doc", (c) => c.json({ payload: BIG }));

// 5. Combined except(etag) + except(compress) on same route
app.use("/both/*", except((c) => c.req.header("x-no-etag") === "1", etag()));
app.use("/both/*", except((c) => c.req.header("x-no-gz") === "1", compress({ threshold: 100 })));
app.get("/both/item", (c) => c.json({ payload: BIG }));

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
      expect(compiled).not.toContain('from "hono/combine"');
      expect(compiled).not.toContain('from "hono/etag"');
      expect(compiled).not.toContain('from "hono/compress"');

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);

      const readDecodedBody = async (res: Response): Promise<string> => {
        const enc = res.headers.get("content-encoding");
        if (enc === "gzip") {
          const buf = await res.arrayBuffer();
          return new TextDecoder().decode(Bun.gunzipSync(new Uint8Array(buf)));
        }
        return res.text();
      };

      const check = async (label: string, req: Request) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("etag"), `${label} etag`).toBe(hRes.headers.get("etag"));
        expect(pRes.headers.get("content-encoding"), `${label} content-encoding`).toBe(
          hRes.headers.get("content-encoding"),
        );
        expect(await readDecodedBody(pRes), `${label} body`).toBe(await readDecodedBody(hRes));
        return hRes;
      };

      // 1. et1 sync & async
      const et1Sync = await check("et1 sync", new Request("http://localhost/et1/sync"));
      expect(et1Sync.headers.get("etag")).toBeTruthy();
      await check(
        "et1 sync 304",
        new Request("http://localhost/et1/sync", {
          headers: { "if-none-match": et1Sync.headers.get("etag")! },
        }),
      );
      const et1SyncBypass = await check(
        "et1 sync bypass",
        new Request("http://localhost/et1/sync", {
          headers: { "x-no-etag": "1", "if-none-match": et1Sync.headers.get("etag")! },
        }),
      );
      expect(et1SyncBypass.status).toBe(200);
      expect(et1SyncBypass.headers.get("etag")).toBeNull();

      const et1Async = await check("et1 async", new Request("http://localhost/et1/async"));
      expect(et1Async.headers.get("etag")).toBeTruthy();
      await check(
        "et1 async 304",
        new Request("http://localhost/et1/async", {
          headers: { "if-none-match": et1Async.headers.get("etag")! },
        }),
      );
      const et1AsyncBypass = await check(
        "et1 async bypass",
        new Request("http://localhost/et1/async", { headers: { "x-no-etag": "1" } }),
      );
      expect(et1AsyncBypass.headers.get("etag")).toBeNull();

      // 2. et2 mixed [path, pred] + weak
      const et2Live = await check("et2 live path bypass", new Request("http://localhost/et2/live"));
      expect(et2Live.headers.get("etag")).toBeNull();
      const et2Cached = await check("et2 cached weak", new Request("http://localhost/et2/cached"));
      expect(et2Cached.headers.get("etag")).toMatch(/^W\/"/);
      const et2QueryBypass = await check(
        "et2 query bypass",
        new Request("http://localhost/et2/cached?raw=1"),
      );
      expect(et2QueryBypass.headers.get("etag")).toBeNull();

      // 3. cp1 sync & async
      const cp1Sync = await check(
        "cp1 sync gzip",
        new Request("http://localhost/cp1/sync", { headers: { "accept-encoding": "gzip" } }),
      );
      expect(cp1Sync.headers.get("content-encoding")).toBe("gzip");
      const cp1SyncBypass = await check(
        "cp1 sync bypass",
        new Request("http://localhost/cp1/sync", {
          headers: { "accept-encoding": "gzip", "x-raw": "1" },
        }),
      );
      expect(cp1SyncBypass.headers.get("content-encoding")).toBeNull();

      const cp1Async = await check(
        "cp1 async gzip",
        new Request("http://localhost/cp1/async", { headers: { "accept-encoding": "gzip" } }),
      );
      expect(cp1Async.headers.get("content-encoding")).toBe("gzip");
      const cp1AsyncBypass = await check(
        "cp1 async bypass",
        new Request("http://localhost/cp1/async", {
          headers: { "accept-encoding": "gzip", "x-raw": "1" },
        }),
      );
      expect(cp1AsyncBypass.headers.get("content-encoding")).toBeNull();

      // 4. cp2 mixed [path, pred]
      const cp2Stream = await check(
        "cp2 stream path bypass",
        new Request("http://localhost/cp2/stream/data", { headers: { "accept-encoding": "gzip" } }),
      );
      expect(cp2Stream.headers.get("content-encoding")).toBeNull();
      const cp2DocGet = await check(
        "cp2 doc GET gzip",
        new Request("http://localhost/cp2/doc", { headers: { "accept-encoding": "gzip" } }),
      );
      expect(cp2DocGet.headers.get("content-encoding")).toBe("gzip");
      const cp2DocPost = await check(
        "cp2 doc POST pred bypass",
        new Request("http://localhost/cp2/doc", {
          method: "POST",
          headers: { "accept-encoding": "gzip" },
        }),
      );
      expect(cp2DocPost.headers.get("content-encoding")).toBeNull();

      // 5. Combined except(etag) + except(compress)
      const bothAll = await check(
        "both active",
        new Request("http://localhost/both/item", { headers: { "accept-encoding": "gzip" } }),
      );
      expect(bothAll.headers.get("etag")).toBeTruthy();
      expect(bothAll.headers.get("content-encoding")).toBe("gzip");

      const bothNoEtag = await check(
        "both no-etag only",
        new Request("http://localhost/both/item", {
          headers: { "accept-encoding": "gzip", "x-no-etag": "1" },
        }),
      );
      expect(bothNoEtag.headers.get("etag")).toBeNull();
      expect(bothNoEtag.headers.get("content-encoding")).toBe("gzip");

      const bothNoGz = await check(
        "both no-gz only",
        new Request("http://localhost/both/item", {
          headers: { "accept-encoding": "gzip", "x-no-gz": "1" },
        }),
      );
      expect(bothNoGz.headers.get("etag")).toBeTruthy();
      expect(bothNoGz.headers.get("content-encoding")).toBeNull();

      const bothNone = await check(
        "both bypassed",
        new Request("http://localhost/both/item", {
          headers: { "accept-encoding": "gzip", "x-no-etag": "1", "x-no-gz": "1" },
        }),
      );
      expect(bothNone.headers.get("etag")).toBeNull();
      expect(bothNone.headers.get("content-encoding")).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses except(cond, prettyJSON / timing / logger) Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-post-mws-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;

    const src = `
import { Hono } from "hono";
import { except } from "hono/combine";
import { prettyJSON } from "hono/pretty-json";
import { timing } from "hono/timing";
import { logger } from "hono/logger";

const app = new Hono();
const entries: string[] = [];
const pushLog = (msg: string) => {
  entries.push(msg);
};

// 1. Predicate except + prettyJSON (force: true, sync & async)
app.use("/pj1/*", except((c) => c.req.header("x-compact") === "1", prettyJSON({ force: true })));
app.get("/pj1/sync", (c) => c.json({ a: 1, b: 2 }));
app.get("/pj1/async", async (c) => {
  await Promise.resolve();
  return c.json({ a: 1, b: 2 });
});

// 2. Mixed array [path, predicate] + prettyJSON (query-triggered, space: 4)
app.use(
  "/pj2/*",
  except(["/pj2/raw", (c) => c.req.header("x-raw") === "1"], prettyJSON({ space: 4 }))
);
app.get("/pj2/raw", (c) => c.json({ x: true }));
app.get("/pj2/fmt", (c) => c.json({ x: true }));

// 3. Predicate except + timing (sync & async)
app.use(
  "/tm1/*",
  except((c) => c.req.header("x-no-timing") === "1", timing({ totalDescription: "Total" }))
);
app.get("/tm1/sync", (c) => c.text("tm-sync"));
app.get("/tm1/async", async (c) => {
  await Promise.resolve();
  return c.text("tm-async");
});

// 4. Mixed array [path, predicate] + timing
app.use("/tm2/*", except(["/tm2/health", (c) => c.req.query("silent") === "1"], timing()));
app.get("/tm2/health", (c) => c.text("ok"));
app.get("/tm2/work", (c) => c.text("work"));

// 5. Predicate & mixed except + logger (sync & async)
app.use("/lg1/*", except((c) => c.req.header("x-quiet") === "1", logger(pushLog)));
app.get("/lg1/sync", (c) => c.text("lg-sync"));
app.get("/lg1/async", async (c) => {
  await Promise.resolve();
  return c.text("lg-async");
});
app.use("/lg2/*", except(["/lg2/health", (c) => c.req.method === "POST"], logger(pushLog)));
app.get("/lg2/health", (c) => c.text("ok"));
app.get("/lg2/item", (c) => c.text("get-item"));
app.post("/lg2/item", (c) => c.text("post-item"));

// 6. Combined except(logger) + except(timing) + except(prettyJSON) on same route
app.use("/all/*", except((c) => c.req.header("x-quiet") === "1", logger(pushLog)));
app.use("/all/*", except((c) => c.req.header("x-no-timing") === "1", timing()));
app.use("/all/*", except((c) => c.req.header("x-compact") === "1", prettyJSON({ force: true })));
app.get("/all/data", (c) => c.json({ ok: true }));

app.get("/dump-logs", (c) => c.json({ count: entries.length, lines: entries.splice(0) }));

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
      expect(compiled).not.toContain('from "hono/combine"');
      expect(compiled).not.toContain('from "hono/pretty-json"');
      expect(compiled).not.toContain('from "hono/timing"');
      expect(compiled).not.toContain('from "hono/logger"');

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(Boolean(pRes.headers.get("server-timing")), `${label} has server-timing`).toBe(
          Boolean(hRes.headers.get("server-timing")),
        );
        const hBody = await hRes.text();
        expect(await pRes.text(), `${label} body`).toBe(hBody);
        return { hRes, body: hBody };
      };

      const checkLogs = async (label: string, expectedCount: number) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(new Request("http://localhost/dump-logs")),
          pyrisMod.default.fetch(new Request("http://localhost/dump-logs")),
        ]);
        const [hDump, pDump] = await Promise.all([hRes.json(), pRes.json()]);
        expect(hDump.count, `${label} hono log count`).toBe(expectedCount);
        expect(pDump.count, `${label} pyris log count`).toBe(hDump.count);
      };

      // 1. pj1 sync & async
      const pj1Sync = await check("pj1 sync pretty", new Request("http://localhost/pj1/sync"));
      expect(pj1Sync.body).toContain("\n");
      const pj1SyncCompact = await check(
        "pj1 sync compact bypass",
        new Request("http://localhost/pj1/sync", { headers: { "x-compact": "1" } }),
      );
      expect(pj1SyncCompact.body).not.toContain("\n");
      const pj1Async = await check("pj1 async pretty", new Request("http://localhost/pj1/async"));
      expect(pj1Async.body).toContain("\n");
      const pj1AsyncCompact = await check(
        "pj1 async compact bypass",
        new Request("http://localhost/pj1/async", { headers: { "x-compact": "1" } }),
      );
      expect(pj1AsyncCompact.body).not.toContain("\n");

      // 2. pj2 mixed [path, pred] + query-triggered
      const pj2Raw = await check("pj2 raw path bypass", new Request("http://localhost/pj2/raw?pretty"));
      expect(pj2Raw.body).not.toContain("\n");
      const pj2Fmt = await check("pj2 fmt query active", new Request("http://localhost/pj2/fmt?pretty"));
      expect(pj2Fmt.body).toContain("    \"x\"");
      const pj2NoQuery = await check("pj2 fmt no query", new Request("http://localhost/pj2/fmt"));
      expect(pj2NoQuery.body).not.toContain("\n");
      const pj2HdrBypass = await check(
        "pj2 fmt header bypass",
        new Request("http://localhost/pj2/fmt?pretty", { headers: { "x-raw": "1" } }),
      );
      expect(pj2HdrBypass.body).not.toContain("\n");

      // 3. tm1 sync & async
      const tm1Sync = await check("tm1 sync active", new Request("http://localhost/tm1/sync"));
      expect(tm1Sync.hRes.headers.get("server-timing")).toContain("total;");
      const tm1SyncBypass = await check(
        "tm1 sync bypass",
        new Request("http://localhost/tm1/sync", { headers: { "x-no-timing": "1" } }),
      );
      expect(tm1SyncBypass.hRes.headers.get("server-timing")).toBeNull();
      const tm1Async = await check("tm1 async active", new Request("http://localhost/tm1/async"));
      expect(tm1Async.hRes.headers.get("server-timing")).toContain("total;");
      const tm1AsyncBypass = await check(
        "tm1 async bypass",
        new Request("http://localhost/tm1/async", { headers: { "x-no-timing": "1" } }),
      );
      expect(tm1AsyncBypass.hRes.headers.get("server-timing")).toBeNull();

      // 4. tm2 mixed [path, pred]
      const tm2Health = await check("tm2 health path bypass", new Request("http://localhost/tm2/health"));
      expect(tm2Health.hRes.headers.get("server-timing")).toBeNull();
      const tm2Work = await check("tm2 work active", new Request("http://localhost/tm2/work"));
      expect(tm2Work.hRes.headers.get("server-timing")).toContain("total;");
      const tm2Silent = await check("tm2 work query bypass", new Request("http://localhost/tm2/work?silent=1"));
      expect(tm2Silent.hRes.headers.get("server-timing")).toBeNull();

      // 5. lg1 & lg2 sync, async & mixed
      await check("lg1 sync logged", new Request("http://localhost/lg1/sync"));
      await checkLogs("lg1 sync logged", 2);
      await check("lg1 sync quiet", new Request("http://localhost/lg1/sync", { headers: { "x-quiet": "1" } }));
      await checkLogs("lg1 sync quiet", 0);
      await check("lg1 async logged", new Request("http://localhost/lg1/async"));
      await checkLogs("lg1 async logged", 2);
      await check("lg1 async quiet", new Request("http://localhost/lg1/async", { headers: { "x-quiet": "1" } }));
      await checkLogs("lg1 async quiet", 0);
      await check("lg2 health path bypass", new Request("http://localhost/lg2/health"));
      await checkLogs("lg2 health path bypass", 0);
      await check("lg2 item GET logged", new Request("http://localhost/lg2/item"));
      await checkLogs("lg2 item GET logged", 2);
      await check("lg2 item POST bypass", new Request("http://localhost/lg2/item", { method: "POST" }));
      await checkLogs("lg2 item POST bypass", 0);

      // 6. Combined all 3 with independent bypasses
      const allOn = await check("all active", new Request("http://localhost/all/data"));
      expect(allOn.hRes.headers.get("server-timing")).toContain("total;");
      expect(allOn.body).toContain("\n");
      await checkLogs("all active", 2);

      const allOnlyPretty = await check(
        "all quiet + no-timing",
        new Request("http://localhost/all/data", {
          headers: { "x-quiet": "1", "x-no-timing": "1" },
        }),
      );
      expect(allOnlyPretty.hRes.headers.get("server-timing")).toBeNull();
      expect(allOnlyPretty.body).toContain("\n");
      await checkLogs("all quiet + no-timing", 0);

      const allOff = await check(
        "all bypassed",
        new Request("http://localhost/all/data", {
          headers: { "x-quiet": "1", "x-no-timing": "1", "x-compact": "1" },
        }),
      );
      expect(allOff.hRes.headers.get("server-timing")).toBeNull();
      expect(allOff.body).not.toContain("\n");
      await checkLogs("all bypassed", 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses except(cond, poweredBy / secureHeaders / requestId / customPost) Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-hdr-rid-", import.meta.url).pathname);
    try {
      const appSrc = `
import { Hono } from "hono";
import { except } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { requestId } from "hono/request-id";

const app = new Hono();

// 1. except(pred, poweredBy) on sync & async routes
app.use("/pb1/*", except((c) => c.req.header("x-hide-pb") === "1", poweredBy({ serverName: "PyrisTest" })));
app.get("/pb1/sync", (c) => c.text("pb-sync"));
app.get("/pb1/async", async (c) => {
  await Promise.resolve();
  return c.json({ ok: true });
});

// 2. except([path, pred], secureHeaders) with mixed condition array & inner poweredBy
app.use("/sh1/*", except(["/sh1/raw", (c) => c.req.query("plain") === "1"], secureHeaders()));
app.use("/sh1/*", poweredBy({ serverName: "InnerPB" }));
app.get("/sh1/page", (c) => c.text("secured"));
app.get("/sh1/raw", (c) => c.text("raw"));

// 3. except(pred, requestId) with c.get("requestId") + JSON serialization parity
app.use("/rid1/*", except((c) => c.req.header("x-no-rid") === "1", requestId()));
app.get("/rid1/sync", (c) => c.json({ id: c.get("requestId"), fallback: c.get("requestId") ?? "none" }));
app.get("/rid1/async", async (c) => {
  await Promise.resolve();
  return c.text(c.get("requestId") ?? "absent");
});

// 4. except([path, pred], requestId({ headerName }))
app.use("/rid2/*", except(["/rid2/health", (c) => c.req.method === "POST"], requestId({ headerName: "X-Trace-Id" })));
app.get("/rid2/health", (c) => c.text(c.get("requestId") ?? "no-trace"));
app.get("/rid2/item", (c) => c.text(c.get("requestId") ?? "no-trace"));
app.post("/rid2/item", (c) => c.text(c.get("requestId") ?? "no-trace"));

// 5. except(pred, custom post-next header middleware)
app.use(
  "/cp1/*",
  except(
    (c) => c.req.header("x-skip-custom") === "1",
    async (c, next) => {
      await next();
      c.header("x-custom-post", "applied");
    },
  ),
);
app.get("/cp1/data", (c) => c.text("custom-ok"));

// 6. Combined except(requestId) + except(poweredBy) + except(secureHeaders)
app.use("/combo/*", except((c) => c.req.header("x-no-rid") === "1", requestId()));
app.use("/combo/*", except((c) => c.req.header("x-no-sh") === "1", secureHeaders()));
app.use("/combo/*", except((c) => c.req.header("x-no-pb") === "1", poweredBy({ serverName: "ComboPB" })));
app.get("/combo/item", (c) => c.json({ id: c.get("requestId") ?? null }));

export default app;
`;
      const srcPath = `${dir}/app.ts`;
      const outPath = `${dir}/app.pyris.js`;
      writeFileSync(srcPath, appSrc);

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const res = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "-o", outPath, "--fail-on-fallback"],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      if (res.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${res.stdout.toString()}\n${res.stderr.toString()}`,
        );
      }

      const outCode = readFileSync(outPath, "utf8");
      expect(outCode).not.toContain("__PyrisContext");
      expect(outCode).not.toContain("hono/combine");
      expect(outCode).not.toContain("hono/powered-by");
      expect(outCode).not.toContain("hono/secure-headers");
      expect(outCode).not.toContain("hono/request-id");

      const honoApp = (await import(`${srcPath}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${outPath}?t=${Date.now()}`)).default;

      async function check(label: string, req: Request) {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label}: status`).toBe(hRes.status);
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label}: body`).toBe(hBody);
        for (const hdr of [
          "x-powered-by",
          "x-content-type-options",
          "x-frame-options",
          "x-request-id",
          "x-trace-id",
          "x-custom-post",
        ]) {
          expect(pRes.headers.get(hdr), `${label}: header ${hdr}`).toBe(hRes.headers.get(hdr));
        }
        return { hRes, pRes, body: hBody };
      }

      // 1. poweredBy
      const pbOn = await check("pb1 sync active", new Request("http://localhost/pb1/sync"));
      expect(pbOn.hRes.headers.get("x-powered-by")).toBe("PyrisTest");
      const pbOff = await check(
        "pb1 sync bypassed",
        new Request("http://localhost/pb1/sync", { headers: { "x-hide-pb": "1" } }),
      );
      expect(pbOff.hRes.headers.get("x-powered-by")).toBeNull();
      const pbAsyncOn = await check("pb1 async active", new Request("http://localhost/pb1/async"));
      expect(pbAsyncOn.hRes.headers.get("x-powered-by")).toBe("PyrisTest");
      const pbAsyncOff = await check(
        "pb1 async bypassed",
        new Request("http://localhost/pb1/async", { headers: { "x-hide-pb": "1" } }),
      );
      expect(pbAsyncOff.hRes.headers.get("x-powered-by")).toBeNull();

      // 2. secureHeaders (outer) + poweredBy (inner)
      const shOn = await check("sh1 page active", new Request("http://localhost/sh1/page"));
      expect(shOn.hRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(shOn.hRes.headers.get("x-powered-by")).toBeNull();
      const shPathBypass = await check("sh1 raw path bypass", new Request("http://localhost/sh1/raw"));
      expect(shPathBypass.hRes.headers.get("x-content-type-options")).toBeNull();
      expect(shPathBypass.hRes.headers.get("x-powered-by")).toBe("InnerPB");
      const shQueryBypass = await check(
        "sh1 page query bypass",
        new Request("http://localhost/sh1/page?plain=1"),
      );
      expect(shQueryBypass.hRes.headers.get("x-content-type-options")).toBeNull();
      expect(shQueryBypass.hRes.headers.get("x-powered-by")).toBe("InnerPB");

      // 3. requestId with forwarded header + bypassed undefined JSON parity
      const ridOn = await check(
        "rid1 sync active",
        new Request("http://localhost/rid1/sync", { headers: { "x-request-id": "req-abc-123" } }),
      );
      expect(ridOn.hRes.headers.get("x-request-id")).toBe("req-abc-123");
      expect(ridOn.body).toBe('{"id":"req-abc-123","fallback":"req-abc-123"}');
      const ridOff = await check(
        "rid1 sync bypassed",
        new Request("http://localhost/rid1/sync", {
          headers: { "x-request-id": "req-abc-123", "x-no-rid": "1" },
        }),
      );
      expect(ridOff.hRes.headers.get("x-request-id")).toBeNull();
      expect(ridOff.body).toBe('{"fallback":"none"}');
      const ridAsyncOn = await check(
        "rid1 async active",
        new Request("http://localhost/rid1/async", { headers: { "x-request-id": "req-async-9" } }),
      );
      expect(ridAsyncOn.hRes.headers.get("x-request-id")).toBe("req-async-9");
      expect(ridAsyncOn.body).toBe("req-async-9");
      const ridAsyncOff = await check(
        "rid1 async bypassed",
        new Request("http://localhost/rid1/async", {
          headers: { "x-request-id": "req-async-9", "x-no-rid": "1" },
        }),
      );
      expect(ridAsyncOff.hRes.headers.get("x-request-id")).toBeNull();
      expect(ridAsyncOff.body).toBe("absent");

      // 4. requestId with [path, pred]
      const rid2Health = await check(
        "rid2 health path bypass",
        new Request("http://localhost/rid2/health", { headers: { "x-trace-id": "tr-1" } }),
      );
      expect(rid2Health.hRes.headers.get("x-trace-id")).toBeNull();
      expect(rid2Health.body).toBe("no-trace");
      const rid2Get = await check(
        "rid2 item GET active",
        new Request("http://localhost/rid2/item", { headers: { "x-trace-id": "tr-2" } }),
      );
      expect(rid2Get.hRes.headers.get("x-trace-id")).toBe("tr-2");
      expect(rid2Get.body).toBe("tr-2");
      const rid2Post = await check(
        "rid2 item POST bypass",
        new Request("http://localhost/rid2/item", {
          method: "POST",
          headers: { "x-trace-id": "tr-3" },
        }),
      );
      expect(rid2Post.hRes.headers.get("x-trace-id")).toBeNull();
      expect(rid2Post.body).toBe("no-trace");

      // 5. custom post-next middleware
      const cpOn = await check("cp1 active", new Request("http://localhost/cp1/data"));
      expect(cpOn.hRes.headers.get("x-custom-post")).toBe("applied");
      const cpOff = await check(
        "cp1 bypassed",
        new Request("http://localhost/cp1/data", { headers: { "x-skip-custom": "1" } }),
      );
      expect(cpOff.hRes.headers.get("x-custom-post")).toBeNull();

      // 6. Combined requestId + secureHeaders + poweredBy
      const comboAll = await check(
        "combo all active",
        new Request("http://localhost/combo/item", { headers: { "x-request-id": "cmb-1" } }),
      );
      expect(comboAll.hRes.headers.get("x-request-id")).toBe("cmb-1");
      expect(comboAll.hRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(comboAll.hRes.headers.get("x-powered-by")).toBeNull();
      const comboNoSh = await check(
        "combo no-sh",
        new Request("http://localhost/combo/item", {
          headers: { "x-request-id": "cmb-2", "x-no-sh": "1" },
        }),
      );
      expect(comboNoSh.hRes.headers.get("x-request-id")).toBe("cmb-2");
      expect(comboNoSh.hRes.headers.get("x-content-type-options")).toBeNull();
      expect(comboNoSh.hRes.headers.get("x-powered-by")).toBe("ComboPB");
      const comboOff = await check(
        "combo all bypassed",
        new Request("http://localhost/combo/item", {
          headers: { "x-request-id": "cmb-3", "x-no-rid": "1", "x-no-sh": "1", "x-no-pb": "1" },
        }),
      );
      expect(comboOff.hRes.headers.get("x-request-id")).toBeNull();
      expect(comboOff.hRes.headers.get("x-content-type-options")).toBeNull();
      expect(comboOff.hRes.headers.get("x-powered-by")).toBeNull();
      expect(comboOff.body).toBe('{"id":null}');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses except(cond, trimTrailingSlash / appendTrailingSlash / languageDetector) Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-ts-lang-", import.meta.url).pathname);
    try {
      const entry = `${dir}/app.ts`;
      const outFile = `${dir}/app.out.js`;
      const src = `
import { Hono } from "hono";
import { except } from "hono/combine";
import { trimTrailingSlash, appendTrailingSlash } from "hono/trailing-slash";
import { languageDetector } from "hono/language";

const app = new Hono();

// 1. except(pred, trimTrailingSlash()) — default post-404 redirect mode
app.use("/ts1/*", except((c) => c.req.header("x-keep-slash") === "1", trimTrailingSlash()));
app.get("/ts1/page", (c) => c.text("ts1-page"));

// 2. except([path, pred], appendTrailingSlash({ alwaysRedirect: true })) — pre-route redirect mode
app.use(
  "/ts2/*",
  except(["/ts2/raw", (c) => c.req.query("no_slash") === "1"], appendTrailingSlash({ alwaysRedirect: true }))
);
app.get("/ts2/doc/", (c) => c.text("ts2-doc-slash"));
app.get("/ts2/doc", (c) => c.text("ts2-doc-noslash"));
app.get("/ts2/raw", (c) => c.text("ts2-raw"));

// 3. except(pred, languageDetector({ caches: ["cookie"] })) — c.get("language") undefined/JSON parity + Set-Cookie guard
app.use(
  "/i1/*",
  except(
    (c) => c.req.header("x-no-lang") === "1",
    languageDetector({
      supportedLanguages: ["en", "ja"],
      fallbackLanguage: "en",
      caches: ["cookie"],
    })
  )
);
app.get("/i1/sync", (c) => c.json({ lang: c.get("language") }));
app.get("/i1/async", async (c) => {
  await Promise.resolve();
  return c.json({ lang: c.get("language") ?? null });
});

// 4. except([path, pred], languageDetector({ caches: false }))
app.use(
  "/i2/*",
  except(
    ["/i2/plain", (c) => c.req.query("skip_lang") === "1"],
    languageDetector({
      supportedLanguages: ["en", "fr"],
      fallbackLanguage: "en",
      caches: false,
    })
  )
);
app.get("/i2/plain", (c) => c.text(c.get("language") ?? "none"));
app.get("/i2/greet", (c) => c.text(c.get("language") ?? "none"));

export default app;
`;
      writeFileSync(entry, src);
      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const proc = Bun.spawnSync(
        [pyrisBin, "build", entry, "--fail-on-fallback", "-o", outFile],
        { cwd: process.cwd(), stderr: "pipe", stdout: "pipe" },
      );
      if (proc.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${proc.stdout.toString()}\n${proc.stderr.toString()}`,
        );
      }

      const compiled = readFileSync(outFile, "utf-8");
      expect(compiled).not.toContain("__PyrisContext");
      expect(compiled).not.toContain("hono/combine");
      expect(compiled).not.toContain("hono/trailing-slash");
      expect(compiled).not.toContain("hono/language");

      const honoMod = await import(`${entry}?hono=${Date.now()}`);
      const pyrisMod = await import(`${outFile}?pyris=${Date.now()}`);
      const honoApp = honoMod.default;
      const pyrisApp = pyrisMod.default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pRes.status, `${label}: status`).toBe(hRes.status);
        expect(pBody, `${label}: body`).toBe(hBody);
        expect(pRes.headers.get("location"), `${label}: location`).toBe(
          hRes.headers.get("location"),
        );
        expect(pRes.headers.get("set-cookie"), `${label}: set-cookie`).toBe(
          hRes.headers.get("set-cookie"),
        );
        return { hRes, pRes, body: pBody };
      };

      // 1. trimTrailingSlash default post-404 mode
      const ts1Ok = await check("ts1 exact", new Request("http://localhost/ts1/page"));
      expect(ts1Ok.hRes.status).toBe(200);
      const ts1Redir = await check("ts1 trailing redirect", new Request("http://localhost/ts1/page/"));
      expect(ts1Redir.hRes.status).toBe(301);
      expect(ts1Redir.hRes.headers.get("location")).toBe("http://localhost/ts1/page");
      const ts1Bypass = await check(
        "ts1 trailing bypassed -> 404",
        new Request("http://localhost/ts1/page/", { headers: { "x-keep-slash": "1" } }),
      );
      expect(ts1Bypass.hRes.status).toBe(404);
      expect(ts1Bypass.hRes.headers.get("location")).toBeNull();

      // 2. appendTrailingSlash alwaysRedirect: true mode
      const ts2Redir = await check("ts2 doc redirect", new Request("http://localhost/ts2/doc"));
      expect(ts2Redir.hRes.status).toBe(301);
      expect(ts2Redir.hRes.headers.get("location")).toBe("http://localhost/ts2/doc/");
      const ts2Slash = await check("ts2 doc/", new Request("http://localhost/ts2/doc/"));
      expect(ts2Slash.hRes.status).toBe(200);
      const ts2Raw = await check("ts2 raw path bypass", new Request("http://localhost/ts2/raw"));
      expect(ts2Raw.hRes.status).toBe(200);
      const ts2QueryBypass = await check(
        "ts2 doc query bypass",
        new Request("http://localhost/ts2/doc?no_slash=1"),
      );
      expect(ts2QueryBypass.hRes.status).toBe(200);
      expect(ts2QueryBypass.body).toBe("ts2-doc-noslash");

      // 3. languageDetector with cookie cache
      const i1Ja = await check(
        "i1 sync ja",
        new Request("http://localhost/i1/sync", { headers: { "accept-language": "ja" } }),
      );
      expect(i1Ja.body).toBe('{"lang":"ja"}');
      expect(i1Ja.hRes.headers.get("set-cookie")).toContain("language=ja");

      const i1Bypass = await check(
        "i1 sync bypassed -> undefined JSON omitted & no set-cookie",
        new Request("http://localhost/i1/sync", {
          headers: { "accept-language": "ja", "x-no-lang": "1" },
        }),
      );
      expect(i1Bypass.body).toBe("{}");
      expect(i1Bypass.hRes.headers.get("set-cookie")).toBeNull();

      const i1Async = await check(
        "i1 async ja",
        new Request("http://localhost/i1/async", { headers: { "accept-language": "ja" } }),
      );
      expect(i1Async.body).toBe('{"lang":"ja"}');
      const i1AsyncBypass = await check(
        "i1 async bypassed",
        new Request("http://localhost/i1/async", {
          headers: { "accept-language": "ja", "x-no-lang": "1" },
        }),
      );
      expect(i1AsyncBypass.body).toBe('{"lang":null}');
      expect(i1AsyncBypass.hRes.headers.get("set-cookie")).toBeNull();

      // 404 path cookie parity
      const i1NfOn = await check(
        "i1 404 active sets cookie",
        new Request("http://localhost/i1/missing", { headers: { "accept-language": "ja" } }),
      );
      expect(i1NfOn.hRes.status).toBe(404);
      expect(i1NfOn.hRes.headers.get("set-cookie")).toContain("language=ja");
      const i1NfOff = await check(
        "i1 404 bypassed skips cookie",
        new Request("http://localhost/i1/missing", {
          headers: { "accept-language": "ja", "x-no-lang": "1" },
        }),
      );
      expect(i1NfOff.hRes.status).toBe(404);
      expect(i1NfOff.hRes.headers.get("set-cookie")).toBeNull();

      // 4. languageDetector mixed [path, pred] without cookie cache
      const i2Plain = await check(
        "i2 plain path bypass",
        new Request("http://localhost/i2/plain", { headers: { "accept-language": "fr" } }),
      );
      expect(i2Plain.body).toBe("none");
      const i2Greet = await check(
        "i2 greet active",
        new Request("http://localhost/i2/greet", { headers: { "accept-language": "fr" } }),
      );
      expect(i2Greet.body).toBe("fr");
      const i2GreetBypass = await check(
        "i2 greet query bypass",
        new Request("http://localhost/i2/greet?skip_lang=1", {
          headers: { "accept-language": "fr" },
        }),
      );
      expect(i2GreetBypass.body).toBe("none");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses except(cond, cors) static, list & dynamic origin Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-cors-", import.meta.url).pathname);
    try {
      const appPath = `${dir}/app.ts`;
      const outPath = `${dir}/out.js`;
      writeFileSync(
        appPath,
        `import { Hono } from "hono";
import { except } from "hono/combine";
import { cors } from "hono/cors";

let dynCalls = 0;
export function resetDynCalls() { dynCalls = 0; }
export function getDynCalls() { return dynCalls; }

const app = new Hono();

// 1. Static Any origin + exposeHeaders bypassed by header
app.use("/c1/*", except((c) => c.req.header("x-no-cors") === "1", cors({
  origin: "*",
  exposeHeaders: ["X-Custom"],
})));
app.get("/c1/sync", (c) => c.json({ ok: 1 }));
app.get("/c1/async", async (c) => {
  await Promise.resolve();
  return c.text("async-ok");
});

// 2. Single origin + credentials + maxAge + mixed [path, pred] + Vary: Origin + OPTIONS + 404
app.use("/c2/*", except(["/c2/internal", (c) => c.req.query("nocors") === "1"], cors({
  origin: "https://app.example.com",
  credentials: true,
  maxAge: 600,
  allowMethods: ["GET", "POST"],
})));
app.get("/c2/internal", (c) => c.text("internal"));
app.get("/c2/data", (c) => c.json({ ok: 2 }));

// 3. List origin bypassed by cookie
app.use("/c3/*", except((c) => c.req.header("x-raw") === "1", cors({
  origin: ["https://a.test", "https://b.test"],
  allowHeaders: ["X-Token"],
})));
app.get("/c3/item", (c) => c.text("item"));

// 4. Dynamic origin callback (must NOT be called when bypassed!)
app.use("/c4/*", except((c) => c.req.header("x-bypass-dyn") === "1", cors({
  origin: (origin) => {
    dynCalls++;
    return origin.endsWith(".ok.test") ? origin : "";
  },
  credentials: true,
})));
app.get("/c4/ping", (c) => c.text("pong"));

export default app;
`,
      );

      const cli = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const res = Bun.spawnSync(
        [cli, "build", appPath, "-o", outPath, "--fail-on-fallback"],
        { cwd: new URL("../..", import.meta.url).pathname },
      );
      const stderr = res.stderr.toString();
      if (res.exitCode !== 0) {
        throw new Error(`pyris build --fail-on-fallback failed:\n${stderr}`);
      }

      const compiledCode = readFileSync(outPath, "utf8");
      expect(compiledCode).not.toContain("hono/combine");
      expect(compiledCode).not.toContain("hono/cors");
      expect(compiledCode).not.toContain("class __PyrisContext");

      const hMod = await import(`${appPath}?t=${Date.now()}`);
      const pMod = await import(`${outPath}?t=${Date.now()}`);
      const honoApp = hMod.default;
      const pyrisApp = pMod.default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label}: status`).toBe(hRes.status);
        expect(await pRes.text(), `${label}: body`).toBe(await hRes.text());
        for (const h of [
          "access-control-allow-origin",
          "access-control-allow-credentials",
          "access-control-expose-headers",
          "access-control-allow-methods",
          "access-control-allow-headers",
          "access-control-max-age",
          "vary",
        ]) {
          expect(pRes.headers.get(h), `${label}: header ${h}`).toBe(hRes.headers.get(h));
        }
        return { hRes, pRes };
      };

      // 1. Static Any origin (sync, async, OPTIONS, bypass)
      const c1On = await check("c1 sync active", new Request("http://localhost/c1/sync"));
      expect(c1On.hRes.headers.get("access-control-allow-origin")).toBe("*");
      expect(c1On.hRes.headers.get("access-control-expose-headers")).toBe("X-Custom");
      const c1Off = await check(
        "c1 sync bypassed",
        new Request("http://localhost/c1/sync", { headers: { "x-no-cors": "1" } }),
      );
      expect(c1Off.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(c1Off.hRes.headers.get("access-control-expose-headers")).toBeNull();
      await check("c1 async active", new Request("http://localhost/c1/async"));
      await check(
        "c1 async bypassed",
        new Request("http://localhost/c1/async", { headers: { "x-no-cors": "1" } }),
      );
      const c1OptOn = await check(
        "c1 OPTIONS active",
        new Request("http://localhost/c1/sync", { method: "OPTIONS" }),
      );
      expect(c1OptOn.hRes.status).toBe(204);
      const c1OptOff = await check(
        "c1 OPTIONS bypassed -> 404",
        new Request("http://localhost/c1/sync", {
          method: "OPTIONS",
          headers: { "x-no-cors": "1" },
        }),
      );
      expect(c1OptOff.hRes.status).toBe(404);

      // 2. Single origin + credentials + mixed [path, pred] + Vary: Origin + OPTIONS + 404
      const c2Internal = await check(
        "c2 internal path bypass",
        new Request("http://localhost/c2/internal", {
          headers: { origin: "https://app.example.com" },
        }),
      );
      expect(c2Internal.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(c2Internal.hRes.headers.get("vary")).toBeNull();

      const c2Match = await check(
        "c2 data matching origin",
        new Request("http://localhost/c2/data", {
          headers: { origin: "https://app.example.com" },
        }),
      );
      expect(c2Match.hRes.headers.get("access-control-allow-origin")).toBe("https://app.example.com");
      expect(c2Match.hRes.headers.get("access-control-allow-credentials")).toBe("true");
      expect(c2Match.hRes.headers.get("vary")).toBe("Origin");

      const c2NoMatch = await check(
        "c2 data non-matching origin",
        new Request("http://localhost/c2/data", {
          headers: { origin: "https://evil.example.com" },
        }),
      );
      expect(c2NoMatch.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(c2NoMatch.hRes.headers.get("vary")).toBe("Origin");

      const c2Bypass = await check(
        "c2 data query bypass",
        new Request("http://localhost/c2/data?nocors=1", {
          headers: { origin: "https://app.example.com" },
        }),
      );
      expect(c2Bypass.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(c2Bypass.hRes.headers.get("access-control-allow-credentials")).toBeNull();
      expect(c2Bypass.hRes.headers.get("vary")).toBeNull();

      const c2OptOn = await check(
        "c2 OPTIONS active",
        new Request("http://localhost/c2/data", {
          method: "OPTIONS",
          headers: {
            origin: "https://app.example.com",
            "access-control-request-headers": "X-Foo, X-Bar",
          },
        }),
      );
      expect(c2OptOn.hRes.status).toBe(204);
      expect(c2OptOn.hRes.headers.get("access-control-max-age")).toBe("600");

      const c2OptOff = await check(
        "c2 OPTIONS query bypass -> 404",
        new Request("http://localhost/c2/data?nocors=1", {
          method: "OPTIONS",
          headers: { origin: "https://app.example.com" },
        }),
      );
      expect(c2OptOff.hRes.status).toBe(404);

      const c2NfOn = await check(
        "c2 404 active",
        new Request("http://localhost/c2/missing", {
          headers: { origin: "https://app.example.com" },
        }),
      );
      expect(c2NfOn.hRes.status).toBe(404);
      expect(c2NfOn.hRes.headers.get("access-control-allow-origin")).toBe("https://app.example.com");

      const c2NfOff = await check(
        "c2 404 query bypass",
        new Request("http://localhost/c2/missing?nocors=1", {
          headers: { origin: "https://app.example.com" },
        }),
      );
      expect(c2NfOff.hRes.status).toBe(404);
      expect(c2NfOff.hRes.headers.get("access-control-allow-origin")).toBeNull();

      // 3. List origin
      const c3Match = await check(
        "c3 list match",
        new Request("http://localhost/c3/item", { headers: { origin: "https://b.test" } }),
      );
      expect(c3Match.hRes.headers.get("access-control-allow-origin")).toBe("https://b.test");
      const c3Off = await check(
        "c3 list bypass",
        new Request("http://localhost/c3/item", {
          headers: { origin: "https://b.test", "x-raw": "1" },
        }),
      );
      expect(c3Off.hRes.headers.get("access-control-allow-origin")).toBeNull();

      // 4. Dynamic origin callback invocation parity
      hMod.resetDynCalls();
      pMod.resetDynCalls();
      const c4On = await check(
        "c4 dynamic active",
        new Request("http://localhost/c4/ping", { headers: { origin: "https://foo.ok.test" } }),
      );
      expect(c4On.hRes.headers.get("access-control-allow-origin")).toBe("https://foo.ok.test");
      expect(pMod.getDynCalls()).toBe(hMod.getDynCalls());
      expect(pMod.getDynCalls()).toBe(1);

      hMod.resetDynCalls();
      pMod.resetDynCalls();
      const c4Off = await check(
        "c4 dynamic bypassed",
        new Request("http://localhost/c4/ping", {
          headers: { origin: "https://foo.ok.test", "x-bypass-dyn": "1" },
        }),
      );
      expect(c4Off.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(pMod.getDynCalls()).toBe(hMod.getDynCalls());
      expect(pMod.getDynCalls()).toBe(0);

      hMod.resetDynCalls();
      pMod.resetDynCalls();
      const c4OptOff = await check(
        "c4 dynamic OPTIONS bypassed",
        new Request("http://localhost/c4/ping", {
          method: "OPTIONS",
          headers: { origin: "https://foo.ok.test", "x-bypass-dyn": "1" },
        }),
      );
      expect(c4OptOff.hRes.status).toBe(404);
      expect(pMod.getDynCalls()).toBe(hMod.getDynCalls());
      expect(pMod.getDynCalls()).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses multi-middleware except(cond, mw1, mw2, ...) and nested every() Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-multi-", import.meta.url).pathname);
    try {
      const appPath = `${dir}/app.ts`;
      const outPath = `${dir}/out.js`;
      writeFileSync(
        appPath,
        `import { Hono } from "hono";
import { except, every } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { timing } from "hono/timing";
import { etag } from "hono/etag";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { prettyJSON } from "hono/pretty-json";
import { bearerAuth } from "hono/bearer-auth";
import { logger } from "hono/logger";

const logs: string[] = [];
const logFn = (s: string) => { logs.push(s); };
export function resetLogs() { logs.length = 0; }
export function getLogCount() { return logs.length; }

const app = new Hono();

// 1. 4 middlewares in a single except(pred, ...)
app.use("/m1/*", except(
  (c) => c.req.header("x-skip") === "1",
  timing(),
  etag(),
  poweredBy(),
  secureHeaders(),
));
app.get("/m1/data", (c) => c.json({ ok: 1 }));
app.get("/m1/async", async (c) => {
  await Promise.resolve();
  return c.text("async-m1");
});

// 2. Mixed [path, pred] + cors + requestId + prettyJSON
app.use("/m2/*", except(
  ["/m2/public", (c) => c.req.query("raw") === "1"],
  cors({ origin: "*" }),
  requestId(),
  prettyJSON({ force: true }),
));
app.get("/m2/public", (c) => c.json({ pub: true, rid: c.get("requestId") }));
app.get("/m2/api", (c) => c.json({ pub: false, rid: c.get("requestId") }));

// 3. Guard (bearerAuth) + post middlewares (poweredBy + logger) in one except()
app.use("/m3/*", except(
  (c) => c.req.header("x-bypass") === "1",
  bearerAuth({ token: "s3cr3t" }),
  poweredBy(),
  logger(logFn),
));
app.get("/m3/secret", (c) => c.text("top-secret"));

// 4. Nested every() inside except(pred, every(mw1, mw2))
app.use("/m4/*", except(
  (c) => c.req.header("x-skip-every") === "1",
  every(poweredBy(), secureHeaders()),
));
app.get("/m4/ok", (c) => c.text("m4-ok"));

export default app;
`,
      );

      const cli = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const res = Bun.spawnSync(
        [cli, "build", appPath, "-o", outPath, "--fail-on-fallback"],
        { cwd: new URL("../..", import.meta.url).pathname },
      );
      const stderr = res.stderr.toString();
      if (res.exitCode !== 0) {
        throw new Error(`pyris build --fail-on-fallback failed:\n${stderr}`);
      }

      const compiledCode = readFileSync(outPath, "utf8");
      expect(compiledCode).not.toContain("hono/combine");
      expect(compiledCode).not.toContain("hono/powered-by");
      expect(compiledCode).not.toContain("hono/secure-headers");
      expect(compiledCode).not.toContain("hono/timing");
      expect(compiledCode).not.toContain("hono/etag");
      expect(compiledCode).not.toContain("hono/cors");
      expect(compiledCode).not.toContain("hono/request-id");
      expect(compiledCode).not.toContain("hono/pretty-json");
      expect(compiledCode).not.toContain("hono/bearer-auth");
      expect(compiledCode).not.toContain("hono/logger");
      expect(compiledCode).not.toContain("class __PyrisContext");

      const hMod = await import(`${appPath}?t=${Date.now()}`);
      const pMod = await import(`${outPath}?t=${Date.now()}`);
      const honoApp = hMod.default;
      const pyrisApp = pMod.default;

      const check = async (label: string, req: Request) => {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label}: status`).toBe(hRes.status);
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label}: body`).toBe(hBody);
        for (const h of [
          "x-powered-by",
          "x-content-type-options",
          "etag",
          "access-control-allow-origin",
        ]) {
          expect(pRes.headers.get(h), `${label}: header ${h}`).toBe(hRes.headers.get(h));
        }
        expect(pRes.headers.has("server-timing"), `${label}: server-timing presence`).toBe(
          hRes.headers.has("server-timing"),
        );
        expect(pRes.headers.has("x-request-id"), `${label}: x-request-id presence`).toBe(
          hRes.headers.has("x-request-id"),
        );
        return { hRes, pRes, hBody, pBody };
      };

      // 1. 4 middlewares active vs bypassed (sync & async)
      const m1On = await check("m1 sync active", new Request("http://localhost/m1/data"));
      expect(m1On.hRes.headers.get("x-powered-by")).toBe("Hono");
      expect(m1On.hRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(m1On.hRes.headers.get("etag")).toBeTruthy();
      expect(m1On.hRes.headers.has("server-timing")).toBe(true);

      const m1Off = await check(
        "m1 sync bypassed",
        new Request("http://localhost/m1/data", { headers: { "x-skip": "1" } }),
      );
      expect(m1Off.hRes.headers.get("x-powered-by")).toBeNull();
      expect(m1Off.hRes.headers.get("x-content-type-options")).toBeNull();
      expect(m1Off.hRes.headers.get("etag")).toBeNull();
      expect(m1Off.hRes.headers.has("server-timing")).toBe(false);

      await check("m1 async active", new Request("http://localhost/m1/async"));
      await check(
        "m1 async bypassed",
        new Request("http://localhost/m1/async", { headers: { "x-skip": "1" } }),
      );

      // 2. Mixed [path, pred] + cors + requestId + prettyJSON
      const m2Pub = await check("m2 public path bypass", new Request("http://localhost/m2/public"));
      expect(m2Pub.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(m2Pub.hRes.headers.has("x-request-id")).toBe(false);
      expect(m2Pub.hBody).toBe('{"pub":true}');

      const m2ApiOn = await check(
        "m2 api active",
        new Request("http://localhost/m2/api", { headers: { "x-request-id": "req-123" } }),
      );
      expect(m2ApiOn.hRes.headers.get("access-control-allow-origin")).toBe("*");
      expect(m2ApiOn.hRes.headers.get("x-request-id")).toBe("req-123");
      expect(m2ApiOn.hBody).toContain("\n");

      const m2ApiOff = await check(
        "m2 api query bypass",
        new Request("http://localhost/m2/api?raw=1", { headers: { "x-request-id": "req-123" } }),
      );
      expect(m2ApiOff.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(m2ApiOff.hRes.headers.has("x-request-id")).toBe(false);
      expect(m2ApiOff.hBody).toBe('{"pub":false}');

      // 3. Guard + post middlewares (401 skips post, 200 runs all, bypass skips all)
      hMod.resetLogs();
      pMod.resetLogs();
      const m3Deny = await check("m3 401 unauthorized", new Request("http://localhost/m3/secret"));
      expect(m3Deny.hRes.status).toBe(401);
      expect(m3Deny.hRes.headers.get("x-powered-by")).toBeNull();
      expect(pMod.getLogCount()).toBe(hMod.getLogCount());
      expect(pMod.getLogCount()).toBe(0);

      hMod.resetLogs();
      pMod.resetLogs();
      const m3Ok = await check(
        "m3 200 authorized",
        new Request("http://localhost/m3/secret", {
          headers: { authorization: "Bearer s3cr3t" },
        }),
      );
      expect(m3Ok.hRes.status).toBe(200);
      expect(m3Ok.hRes.headers.get("x-powered-by")).toBe("Hono");
      expect(pMod.getLogCount()).toBe(hMod.getLogCount());
      expect(pMod.getLogCount()).toBe(2);

      hMod.resetLogs();
      pMod.resetLogs();
      const m3Bypass = await check(
        "m3 bypassed",
        new Request("http://localhost/m3/secret", { headers: { "x-bypass": "1" } }),
      );
      expect(m3Bypass.hRes.status).toBe(200);
      expect(m3Bypass.hRes.headers.get("x-powered-by")).toBeNull();
      expect(pMod.getLogCount()).toBe(hMod.getLogCount());
      expect(pMod.getLogCount()).toBe(0);

      // 4. Nested every() inside except()
      const m4On = await check("m4 every active", new Request("http://localhost/m4/ok"));
      expect(m4On.hRes.headers.get("x-powered-by")).toBe("Hono");
      expect(m4On.hRes.headers.get("x-content-type-options")).toBe("nosniff");
      const m4Off = await check(
        "m4 every bypassed",
        new Request("http://localhost/m4/ok", { headers: { "x-skip-every": "1" } }),
      );
      expect(m4Off.hRes.headers.get("x-powered-by")).toBeNull();
      expect(m4Off.hRes.headers.get("x-content-type-options")).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses nested except(cond1, except(cond2, mw)) and some(except(cond, guard), guard) Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-nested-except-", import.meta.url).pathname);
    try {
      const appSrc = `
import { Hono } from "hono";
import { except, every, some } from "hono/combine";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";

const app = new Hono();

// 1. Simple 2-level nested except(pred1, except(pred2, poweredBy()))
app.use(
  "/n1/*",
  except(
    (c) => c.req.header("x-outer") === "1",
    except((c) => c.req.header("x-inner") === "1", poweredBy())
  )
);
app.get("/n1/ok", (c) => c.text("n1"));

// 2. 3-level nested except + mixed array + multi-middleware + every()
app.use(
  "/n2/*",
  except(
    ["/n2/pub", (c) => c.req.query("skip") === "1"],
    cors({ origin: "*" }),
    except(
      (c) => c.req.header("x-no-id") === "1",
      requestId(),
      every(
        poweredBy(),
        except((c) => c.req.header("x-no-sec") === "1", secureHeaders())
      )
    )
  )
);
app.get("/n2/pub", (c) => c.json({ id: c.get("requestId") }));
app.get("/n2/api", (c) => c.json({ id: c.get("requestId") }));

// 3. Nested except(pred, except(staticPath, bearerAuth))
app.use(
  "/n3/*",
  except(
    (c) => c.req.header("x-admin-bypass") === "1",
    except("/n3/public", bearerAuth({ token: "nest-tok" }))
  )
);
app.get("/n3/public", (c) => c.text("pub3"));
app.get("/n3/secret", (c) => c.text("sec3"));

// 4. except() nested inside some()
app.use(
  "/n4/*",
  some(
    except((c) => c.req.header("x-free") === "1", bearerAuth({ token: "tok4" })),
    basicAuth({ username: "u4", password: "p4" })
  )
);
app.get("/n4/data", (c) => c.text("data4"));

export default app;
`;
      const appPath = `${dir}/app.ts`;
      const outJsPath = `${dir}/app.compiled.js`;
      writeFileSync(appPath, appSrc);

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const buildProc = Bun.spawnSync(
        [pyrisBin, "build", appPath, "--fail-on-fallback", "-o", outJsPath],
        { cwd: process.cwd() },
      );
      if (buildProc.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${buildProc.stdout.toString()}\n${buildProc.stderr.toString()}`,
        );
      }

      const compiledCode = readFileSync(outJsPath, "utf8");
      expect(compiledCode).not.toContain("__PyrisContext");
      expect(compiledCode).not.toContain("hono/combine");
      expect(compiledCode).not.toContain("hono/powered-by");
      expect(compiledCode).not.toContain("hono/secure-headers");
      expect(compiledCode).not.toContain("hono/cors");
      expect(compiledCode).not.toContain("hono/request-id");
      expect(compiledCode).not.toContain("hono/bearer-auth");
      expect(compiledCode).not.toContain("hono/basic-auth");

      const hMod = await import(`${appPath}?t=${Date.now()}`);
      const pMod = await import(`${outJsPath}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const [hRes, pRes] = await Promise.all([
          hMod.default.fetch(req.clone()),
          pMod.default.fetch(req.clone()),
        ]);
        const [hBody, pBody] = await Promise.all([hRes.text(), pRes.text()]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pBody, `${label} body`).toBe(hBody);
        for (const hdr of [
          "x-powered-by",
          "x-content-type-options",
          "access-control-allow-origin",
          "x-request-id",
          "www-authenticate",
        ]) {
          expect(pRes.headers.get(hdr), `${label} header ${hdr}`).toBe(hRes.headers.get(hdr));
        }
        return { hRes, hBody };
      };

      // 1. 2-level nested except
      const n1On = await check("n1 active", new Request("http://localhost/n1/ok"));
      expect(n1On.hRes.headers.get("x-powered-by")).toBe("Hono");
      const n1Outer = await check(
        "n1 outer skip",
        new Request("http://localhost/n1/ok", { headers: { "x-outer": "1" } }),
      );
      expect(n1Outer.hRes.headers.get("x-powered-by")).toBeNull();
      const n1Inner = await check(
        "n1 inner skip",
        new Request("http://localhost/n1/ok", { headers: { "x-inner": "1" } }),
      );
      expect(n1Inner.hRes.headers.get("x-powered-by")).toBeNull();
      const n1Both = await check(
        "n1 both skip",
        new Request("http://localhost/n1/ok", { headers: { "x-outer": "1", "x-inner": "1" } }),
      );
      expect(n1Both.hRes.headers.get("x-powered-by")).toBeNull();

      // 2. 3-level nested except + mixed array + multi-middleware + every
      const n2Pub = await check(
        "n2 pub path skip all",
        new Request("http://localhost/n2/pub", { headers: { "x-request-id": "rid-1" } }),
      );
      expect(n2Pub.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(n2Pub.hRes.headers.get("x-request-id")).toBeNull();
      expect(n2Pub.hRes.headers.get("x-powered-by")).toBeNull();
      expect(n2Pub.hRes.headers.get("x-content-type-options")).toBeNull();
      expect(n2Pub.hBody).toBe("{}");

      const n2SkipQuery = await check(
        "n2 query skip all",
        new Request("http://localhost/n2/api?skip=1", { headers: { "x-request-id": "rid-2" } }),
      );
      expect(n2SkipQuery.hRes.headers.get("access-control-allow-origin")).toBeNull();
      expect(n2SkipQuery.hRes.headers.get("x-request-id")).toBeNull();

      const n2All = await check(
        "n2 all active",
        new Request("http://localhost/n2/api", { headers: { "x-request-id": "rid-3" } }),
      );
      expect(n2All.hRes.headers.get("access-control-allow-origin")).toBe("*");
      expect(n2All.hRes.headers.get("x-request-id")).toBe("rid-3");
      expect(n2All.hRes.headers.get("x-powered-by")).toBe("Hono");
      expect(n2All.hRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(n2All.hBody).toBe('{"id":"rid-3"}');

      const n2NoId = await check(
        "n2 inner skip id+powered+sec",
        new Request("http://localhost/n2/api", {
          headers: { "x-request-id": "rid-4", "x-no-id": "1" },
        }),
      );
      expect(n2NoId.hRes.headers.get("access-control-allow-origin")).toBe("*");
      expect(n2NoId.hRes.headers.get("x-request-id")).toBeNull();
      expect(n2NoId.hRes.headers.get("x-powered-by")).toBeNull();
      expect(n2NoId.hRes.headers.get("x-content-type-options")).toBeNull();
      expect(n2NoId.hBody).toBe("{}");

      const n2NoSec = await check(
        "n2 3rd-level skip sec only",
        new Request("http://localhost/n2/api", {
          headers: { "x-request-id": "rid-5", "x-no-sec": "1" },
        }),
      );
      expect(n2NoSec.hRes.headers.get("access-control-allow-origin")).toBe("*");
      expect(n2NoSec.hRes.headers.get("x-request-id")).toBe("rid-5");
      expect(n2NoSec.hRes.headers.get("x-powered-by")).toBe("Hono");
      expect(n2NoSec.hRes.headers.get("x-content-type-options")).toBeNull();

      // 3. Nested except(pred, except(staticPath, bearerAuth))
      const n3Pub = await check("n3 public path", new Request("http://localhost/n3/public"));
      expect(n3Pub.hRes.status).toBe(200);
      const n3Bypass = await check(
        "n3 admin bypass",
        new Request("http://localhost/n3/secret", { headers: { "x-admin-bypass": "1" } }),
      );
      expect(n3Bypass.hRes.status).toBe(200);
      const n3Deny = await check("n3 unauth", new Request("http://localhost/n3/secret"));
      expect(n3Deny.hRes.status).toBe(401);
      const n3Ok = await check(
        "n3 bearer ok",
        new Request("http://localhost/n3/secret", {
          headers: { authorization: "Bearer nest-tok" },
        }),
      );
      expect(n3Ok.hRes.status).toBe(200);

      // 4. some(except(cond, bearerAuth), basicAuth)
      const basic4 = `Basic ${Buffer.from("u4:p4").toString("base64")}`;
      const n4Free = await check(
        "n4 free bypass",
        new Request("http://localhost/n4/data", { headers: { "x-free": "1" } }),
      );
      expect(n4Free.hRes.status).toBe(200);
      const n4Bearer = await check(
        "n4 bearer ok",
        new Request("http://localhost/n4/data", { headers: { authorization: "Bearer tok4" } }),
      );
      expect(n4Bearer.hRes.status).toBe(200);
      const n4Basic = await check(
        "n4 basic fallback ok",
        new Request("http://localhost/n4/data", { headers: { authorization: basic4 } }),
      );
      expect(n4Basic.hRes.status).toBe(200);
      const n4Deny = await check("n4 unauth", new Request("http://localhost/n4/data"));
      expect(n4Deny.hRes.status).toBe(401);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses except(cond, cache(...)) and except(cond, methodOverride(...)) Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-cache-mo-", import.meta.url).pathname);
    const prevCaches = (globalThis as any).caches;
    const makeMockCaches = () => {
      const stores = new Map<string, Map<string, Response>>();
      return {
        async open(name: string) {
          let store = stores.get(name);
          if (!store) {
            store = new Map();
            stores.set(name, store);
          }
          return {
            async match(req: Request | string) {
              const key = typeof req === "string" ? req : req.url;
              const hit = store!.get(key);
              return hit ? hit.clone() : undefined;
            },
            async put(req: Request | string, res: Response) {
              const key = typeof req === "string" ? req : req.url;
              store!.set(key, res.clone());
            },
          };
        },
      };
    };

    try {
      const appSrc = `
import { Hono } from "hono";
import { except } from "hono/combine";
import { cache } from "hono/cache";
import { methodOverride } from "hono/method-override";

const app = new Hono();
let cacheHits = 0;
export const resetHits = () => { cacheHits = 0; };
export const getHits = () => cacheHits;

// 1. Mixed array [path, pred] except + cache (wait: true)
app.use(
  "/ca/*",
  except(
    ["/ca/live", (c) => c.req.header("x-nocache") === "1"],
    cache({ cacheName: "test-cache", cacheControl: "max-age=60", wait: true })
  )
);
app.get("/ca/item", (c) => {
  cacheHits++;
  return c.text(\`v-\${cacheHits}\`);
});
app.get("/ca/live", (c) => {
  cacheHits++;
  return c.text(\`live-\${cacheHits}\`);
});

// 2. Predicate except + methodOverride (header)
app.use(
  "/mo1/*",
  except(
    (c) => c.req.header("x-no-override") === "1",
    methodOverride({ app, header: "X-HTTP-Method-Override" })
  )
);
app.post("/mo1/item", (c) => c.text("posted-1"));
app.delete("/mo1/item", (c) => c.text("deleted-1"));

// 3. Mixed array [path, pred] except + methodOverride (query)
app.use(
  "/mo2/*",
  except(
    ["/mo2/raw", (c) => c.req.header("x-skip-q") === "1"],
    methodOverride({ app, query: "_method" })
  )
);
app.post("/mo2/item", (c) => c.text("posted-2"));
app.put("/mo2/item", (c) => c.text("put-2"));
app.post("/mo2/raw", (c) => c.text("raw-post-2"));
app.put("/mo2/raw", (c) => c.text("raw-put-2"));

// 4. Predicate except + methodOverride (form)
app.use(
  "/mo3/*",
  except(
    (c) => c.req.header("x-skip-form") === "1",
    methodOverride({ app, form: "_method" })
  )
);
app.post("/mo3/item", (c) => c.text("posted-3"));
app.delete("/mo3/item", (c) => c.text("deleted-3"));

export default app;
`;
      const appPath = `${dir}/app.ts`;
      const outJsPath = `${dir}/app.compiled.js`;
      writeFileSync(appPath, appSrc);

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const buildProc = Bun.spawnSync(
        [pyrisBin, "build", appPath, "--fail-on-fallback", "-o", outJsPath],
        { cwd: process.cwd() },
      );
      if (buildProc.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${buildProc.stdout.toString()}\n${buildProc.stderr.toString()}`,
        );
      }

      const compiledCode = readFileSync(outJsPath, "utf8");
      expect(compiledCode).not.toContain("__PyrisContext");
      expect(compiledCode).not.toContain('"hono/combine"');
      expect(compiledCode).not.toContain('"hono/cache"');
      expect(compiledCode).not.toContain('"hono/method-override"');

      // 1. Cache parity (separate mock CacheStorage per runtime; install before importing Hono cache())
      const hCaches = makeMockCaches();
      const pCaches = makeMockCaches();
      (globalThis as any).caches = hCaches;
      const hMod = await import(`${appPath}?t=${Date.now()}`);
      const pMod = await import(`${outJsPath}?t=${Date.now()}`);
      const runCachePair = async (label: string, req: Request) => {
        (globalThis as any).caches = hCaches;
        const hRes = await hMod.default.fetch(req.clone());
        const hBody = await hRes.text();
        (globalThis as any).caches = pCaches;
        const pRes = await pMod.default.fetch(req.clone());
        const pBody = await pRes.text();
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pBody, `${label} body`).toBe(hBody);
        expect(pRes.headers.get("cache-control"), `${label} cache-control`).toBe(
          hRes.headers.get("cache-control"),
        );
        expect(pMod.getHits(), `${label} hits`).toBe(hMod.getHits());
        return { hRes, hBody };
      };

      hMod.resetHits();
      pMod.resetHits();
      const c1 = await runCachePair("ca miss", new Request("http://localhost/ca/item"));
      expect(c1.hBody).toBe("v-1");
      expect(c1.hRes.headers.get("cache-control")).toBe("max-age=60");

      const c2 = await runCachePair("ca hit", new Request("http://localhost/ca/item"));
      expect(c2.hBody).toBe("v-1");
      expect(pMod.getHits()).toBe(1);

      const c3 = await runCachePair(
        "ca pred bypass",
        new Request("http://localhost/ca/item", { headers: { "x-nocache": "1" } }),
      );
      expect(c3.hBody).toBe("v-2");
      expect(c3.hRes.headers.get("cache-control")).toBeNull();
      expect(pMod.getHits()).toBe(2);

      const c4 = await runCachePair("ca path bypass 1", new Request("http://localhost/ca/live"));
      expect(c4.hBody).toBe("live-3");
      expect(c4.hRes.headers.get("cache-control")).toBeNull();
      const c5 = await runCachePair("ca path bypass 2", new Request("http://localhost/ca/live"));
      expect(c5.hBody).toBe("live-4");

      // 2-4. methodOverride parity
      const checkMo = async (label: string, req: Request) => {
        const [hRes, pRes] = await Promise.all([
          hMod.default.fetch(req.clone()),
          pMod.default.fetch(req.clone()),
        ]);
        const [hBody, pBody] = await Promise.all([hRes.text(), pRes.text()]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pBody, `${label} body`).toBe(hBody);
        return hBody;
      };

      expect(
        await checkMo(
          "mo1 header active",
          new Request("http://localhost/mo1/item", {
            method: "POST",
            headers: { "X-HTTP-Method-Override": "DELETE", "x-req": "1" },
          }),
        ),
      ).toBe("deleted-1");
      expect(
        await checkMo(
          "mo1 header bypass",
          new Request("http://localhost/mo1/item", {
            method: "POST",
            headers: { "X-HTTP-Method-Override": "DELETE", "x-no-override": "1" },
          }),
        ),
      ).toBe("posted-1");

      expect(
        await checkMo(
          "mo2 query active",
          new Request("http://localhost/mo2/item?_method=PUT", { method: "POST" }),
        ),
      ).toBe("put-2");
      expect(
        await checkMo(
          "mo2 query path bypass",
          new Request("http://localhost/mo2/raw?_method=PUT", { method: "POST" }),
        ),
      ).toBe("raw-post-2");
      expect(
        await checkMo(
          "mo2 query pred bypass",
          new Request("http://localhost/mo2/item?_method=PUT", {
            method: "POST",
            headers: { "x-skip-q": "1" },
          }),
        ),
      ).toBe("posted-2");

      expect(
        await checkMo(
          "mo3 form active",
          new Request("http://localhost/mo3/item", {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: "_method=DELETE",
          }),
        ),
      ).toBe("deleted-3");
      expect(
        await checkMo(
          "mo3 form bypass",
          new Request("http://localhost/mo3/item", {
            method: "POST",
            headers: {
              "content-type": "application/x-www-form-urlencoded",
              "x-skip-form": "1",
            },
            body: "_method=DELETE",
          }),
        ),
      ).toBe("posted-3");
    } finally {
      (globalThis as any).caches = prevCaches;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("except(cond, customPreMw / customPrePostMw / verifyToken) matches Hono v5 with Zero-Context fusion", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-except-custom-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/out.mjs`;

    const src = `
import { Hono } from "hono";
import { except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { HTTPException } from "hono/http-exception";

const app = new Hono<{ Variables: { role?: string; trace?: string; outer?: string } }>();

// 1. Custom sync guard (403 early return) + 404 path
app.use(
  "/g1/*",
  except((c) => c.req.header("x-bypass") === "1", async (c, next) => {
    if (c.req.header("x-key") !== "ok") return c.text("denied", 403);
    await next();
  })
);
app.get("/g1/data", (c) => c.text("ok1"));

// 2. Mixed [path, predicate] + custom c.set() (JSON key omission / undefined parity)
app.use(
  "/g2/*",
  except(["/g2/public", (c) => c.req.query("skip") === "1"], async (c, next) => {
    c.set("role", "member");
    await next();
  })
);
app.get("/g2/public", (c) => c.json({ role: c.get("role") }));
app.get("/g2/private", (c) => c.json({ role: c.get("role") }));

// 3. Outer c.set() + inner except(cond, c.set()) override + combined pre/post + HTTPException
app.use("/g3/*", async (c, next) => {
  c.set("outer", "base");
  await next();
});
app.use(
  "/g3/*",
  except((c) => c.req.header("x-skip-both") === "1", async (c, next) => {
    const tag = c.req.header("x-tag") ?? "def";
    c.set("outer", "overridden:" + tag);
    c.set("trace", tag);
    if (tag === "block") throw new HTTPException(401, { message: "blocked" });
    await next();
    c.header("X-Traced", tag);
  })
);
app.get("/g3/item", (c) => c.json({ outer: c.get("outer"), trace: c.get("trace") ?? "none" }));

// 4. Async custom guard + c.set() wrapped in except()
app.use(
  "/g4/*",
  except((c) => c.req.header("x-no-async") === "1", async (c, next) => {
    const resolved = await Promise.resolve(c.req.header("x-user") ?? "");
    if (!resolved) return c.text("unauth-async", 401);
    c.set("role", "async:" + resolved);
    await next();
  })
);
app.get("/g4/me", (c) => c.json({ role: c.get("role") ?? "anon" }));

// 5. Callback-backed bearerAuth({ verifyToken }) wrapped in except()
app.use(
  "/g5/*",
  except(
    (c) => c.req.header("x-open") === "1",
    bearerAuth({ verifyToken: (token) => token === "secret-cb" })
  )
);
app.get("/g5/item", (c) => c.text("ok5"));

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
      expect(compiled).not.toContain('from "hono/combine"');
      expect(compiled).not.toContain('from "hono/bearer-auth"');

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        const [hBody, pBody] = await Promise.all([hRes.text(), pRes.text()]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("x-traced"), `${label} x-traced`).toBe(
          hRes.headers.get("x-traced"),
        );
        expect(pBody, `${label} body`).toBe(hBody);
        return { status: hRes.status, body: hBody, traced: hRes.headers.get("x-traced") };
      };

      // 1. Custom sync guard + 404
      expect((await check("g1 deny", new Request("http://localhost/g1/data"))).status).toBe(403);
      expect(
        (
          await check(
            "g1 allow",
            new Request("http://localhost/g1/data", { headers: { "x-key": "ok" } }),
          )
        ).body,
      ).toBe("ok1");
      expect(
        (
          await check(
            "g1 bypass",
            new Request("http://localhost/g1/data", { headers: { "x-bypass": "1" } }),
          )
        ).body,
      ).toBe("ok1");
      expect((await check("g1 404 deny", new Request("http://localhost/g1/missing"))).status).toBe(
        403,
      );
      expect(
        (
          await check(
            "g1 404 bypass",
            new Request("http://localhost/g1/missing", { headers: { "x-bypass": "1" } }),
          )
        ).status,
      ).toBe(404);

      // 2. Mixed [path, pred] + c.set() undefined parity
      expect((await check("g2 public", new Request("http://localhost/g2/public"))).body).toBe("{}");
      expect((await check("g2 private", new Request("http://localhost/g2/private"))).body).toBe(
        '{"role":"member"}',
      );
      expect(
        (await check("g2 private skip", new Request("http://localhost/g2/private?skip=1"))).body,
      ).toBe("{}");

      // 3. Outer c.set() + inner override + pre/post + HTTPException
      const g3Active = await check(
        "g3 active",
        new Request("http://localhost/g3/item", { headers: { "x-tag": "t1" } }),
      );
      expect(g3Active.body).toBe('{"outer":"overridden:t1","trace":"t1"}');
      expect(g3Active.traced).toBe("t1");
      const g3Bypass = await check(
        "g3 bypass",
        new Request("http://localhost/g3/item", {
          headers: { "x-tag": "block", "x-skip-both": "1" },
        }),
      );
      expect(g3Bypass.status).toBe(200);
      expect(g3Bypass.body).toBe('{"outer":"base","trace":"none"}');
      expect(g3Bypass.traced).toBeNull();
      const g3Block = await check(
        "g3 block",
        new Request("http://localhost/g3/item", { headers: { "x-tag": "block" } }),
      );
      expect(g3Block.status).toBe(401);
      expect(g3Block.traced).toBeNull();

      // 4. Async custom guard + c.set()
      expect((await check("g4 deny", new Request("http://localhost/g4/me"))).status).toBe(401);
      expect(
        (
          await check(
            "g4 allow",
            new Request("http://localhost/g4/me", { headers: { "x-user": "alice" } }),
          )
        ).body,
      ).toBe('{"role":"async:alice"}');
      expect(
        (
          await check(
            "g4 bypass",
            new Request("http://localhost/g4/me", { headers: { "x-no-async": "1" } }),
          )
        ).body,
      ).toBe('{"role":"anon"}');

      // 5. Callback-backed bearerAuth({ verifyToken })
      expect((await check("g5 deny", new Request("http://localhost/g5/item"))).status).toBe(401);
      expect(
        (
          await check(
            "g5 allow",
            new Request("http://localhost/g5/item", {
              headers: { authorization: "Bearer secret-cb" },
            }),
          )
        ).body,
      ).toBe("ok5");
      expect(
        (
          await check(
            "g5 bypass",
            new Request("http://localhost/g5/item", { headers: { "x-open": "1" } }),
          )
        ).body,
      ).toBe("ok5");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("some() with callback bearerAuth/basicAuth/csrf and custom sync/async guards matches Hono v5 with Zero-Context fusion", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-some-custom-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/out.mjs`;

    const src = `
import { Hono } from "hono";
import { some, every, except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { csrf } from "hono/csrf";
import { HTTPException } from "hono/http-exception";

const checkTokenAsync = async (tok: string) => tok === "async-tok";
const checkKeyAsync = async (k: string) => k === "async-key";
const throwingVerify = (tok: string) => {
  if (tok === "boom") throw new Error("verify crashed");
  return tok === "good-tok";
};

const app = new Hono();

// 1. some(bearerAuth({ verifyToken }), basicAuth({ verifyUser })) — sync & throwing callback fallthrough + 404
app.use(
  "/s1/*",
  some(
    bearerAuth({ verifyToken: (t) => throwingVerify(t) }),
    basicAuth({ verifyUser: (u, p) => u === "admin" && p === "pw1" }),
  ),
);
app.get("/s1/data", (c) => c.text("s1-ok"));

// 2. some(async bearerAuth({ verifyToken }), custom async throwing guard)
app.use(
  "/s2/*",
  some(
    bearerAuth({ verifyToken: async (t) => await checkTokenAsync(t) }),
    async (c, next) => {
      const k = c.req.header("x-api-key") ?? "";
      if (!(await checkKeyAsync(k))) {
        throw new HTTPException(401, { message: "bad api key" });
      }
      await next();
    },
  ),
);
app.get("/s2/data", (c) => c.text("s2-ok"));

// 3. some(custom non-throw early-return guard, bearerAuth) — Hono v5 short-circuits on returned Response
app.use(
  "/s3/*",
  some(
    async (c, next) => {
      if (c.req.header("x-block") === "1") {
        return c.text("Hard Blocked", 403);
      }
      if (c.req.header("x-key") !== "ok") {
        throw new HTTPException(401, { message: "need key" });
      }
      await next();
    },
    bearerAuth({ token: "fallback-tok" }),
  ),
);
app.get("/s3/data", (c) => c.text("s3-ok"));

// 4. some(csrf({ origin: fn }), bearerAuth({ verifyToken })) — callback CSRF + callback Bearer
app.use(
  "/s4/*",
  some(
    csrf({ origin: (o) => o === "https://trusted.example" }),
    bearerAuth({ verifyToken: (t) => t === "s4-tok" }),
  ),
);
app.post("/s4/submit", (c) => c.text("s4-ok"));

// 5. some(except(cond, customGuard), every(customGuard1, customGuard2))
app.use(
  "/s5/*",
  some(
    except(
      (c) => c.req.header("x-open") === "1",
      async (c, next) => {
        if (c.req.header("x-first") !== "1") {
          throw new HTTPException(401, { message: "no first" });
        }
        await next();
      },
    ),
    every(
      async (c, next) => {
        if (c.req.header("x-a") !== "1") throw new HTTPException(401, { message: "no a" });
        await next();
      },
      async (c, next) => {
        if (c.req.header("x-b") !== "1") throw new HTTPException(401, { message: "no b" });
        await next();
      },
    ),
  ),
);
app.get("/s5/data", (c) => c.text("s5-ok"));

export default app;
`;
    writeFileSync(srcPath, src);
    try {
      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const proc = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "-o", outPath, "--fail-on-fallback"],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      if (proc.exitCode !== 0) {
        throw new Error(
          `pyris build --fail-on-fallback failed:\n${proc.stdout.toString()}\n${proc.stderr.toString()}`,
        );
      }

      const compiled = readFileSync(outPath, "utf8");
      expect(compiled).not.toContain("__PyrisContext");
      expect(compiled).not.toContain("hono/combine");
      expect(compiled).not.toContain("hono/bearer-auth");
      expect(compiled).not.toContain("hono/basic-auth");
      expect(compiled).not.toContain("hono/csrf");
      expect(compiled).not.toContain("hono/http-exception");

      const honoApp = (await import(`${srcPath}?t=${Date.now()}`)).default;
      const pyrisApp = (await import(`${outPath}?t=${Date.now()}`)).default;

      async function check(label: string, req: Request) {
        const hRes = await honoApp.fetch(req.clone());
        const pRes = await pyrisApp.fetch(req.clone());
        expect(pRes.status, `${label}: status`).toBe(hRes.status);
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label}: body`).toBe(hBody);
        expect(pRes.headers.get("www-authenticate"), `${label}: www-authenticate`).toBe(
          hRes.headers.get("www-authenticate"),
        );
        return { status: pRes.status, body: pBody };
      }

      const basicCred = "Basic " + btoa("admin:pw1");

      // 1. some(bearerAuth({ verifyToken }), basicAuth({ verifyUser }))
      expect((await check("s1 deny", new Request("http://localhost/s1/data"))).status).toBe(401);
      expect(
        (
          await check(
            "s1 bearer ok",
            new Request("http://localhost/s1/data", { headers: { authorization: "Bearer good-tok" } }),
          )
        ).body,
      ).toBe("s1-ok");
      expect(
        (
          await check(
            "s1 basic ok",
            new Request("http://localhost/s1/data", { headers: { authorization: basicCred } }),
          )
        ).body,
      ).toBe("s1-ok");
      expect(
        (
          await check(
            "s1 throwing verifyToken falls through to basic 401",
            new Request("http://localhost/s1/data", { headers: { authorization: "Bearer boom" } }),
          )
        ).status,
      ).toBe(401);
      expect((await check("s1 404 deny", new Request("http://localhost/s1/missing"))).status).toBe(
        401,
      );
      expect(
        (
          await check(
            "s1 404 bearer ok",
            new Request("http://localhost/s1/missing", {
              headers: { authorization: "Bearer good-tok" },
            }),
          )
        ).status,
      ).toBe(404);

      // 2. some(async bearerAuth, custom async throwing guard)
      expect((await check("s2 deny", new Request("http://localhost/s2/data"))).status).toBe(401);
      expect(
        (
          await check(
            "s2 async bearer ok",
            new Request("http://localhost/s2/data", {
              headers: { authorization: "Bearer async-tok" },
            }),
          )
        ).body,
      ).toBe("s2-ok");
      expect(
        (
          await check(
            "s2 async api key ok",
            new Request("http://localhost/s2/data", { headers: { "x-api-key": "async-key" } }),
          )
        ).body,
      ).toBe("s2-ok");

      // 3. some(custom non-throw early-return guard, bearerAuth)
      expect(
        (
          await check(
            "s3 hard block does not fall through even with valid bearer",
            new Request("http://localhost/s3/data", {
              headers: { "x-block": "1", authorization: "Bearer fallback-tok" },
            }),
          )
        ).status,
      ).toBe(403);
      expect(
        (
          await check(
            "s3 throw falls through to bearer ok",
            new Request("http://localhost/s3/data", {
              headers: { authorization: "Bearer fallback-tok" },
            }),
          )
        ).body,
      ).toBe("s3-ok");
      expect(
        (
          await check(
            "s3 key ok",
            new Request("http://localhost/s3/data", { headers: { "x-key": "ok" } }),
          )
        ).body,
      ).toBe("s3-ok");
      expect((await check("s3 both fail", new Request("http://localhost/s3/data"))).status).toBe(
        401,
      );

      // 4. some(csrf({ origin: fn }), bearerAuth({ verifyToken }))
      expect(
        (
          await check(
            "s4 csrf trusted origin ok",
            new Request("http://localhost/s4/submit", {
              method: "POST",
              headers: { origin: "https://trusted.example" },
            }),
          )
        ).body,
      ).toBe("s4-ok");
      expect(
        (
          await check(
            "s4 bad origin falls through to bearer ok",
            new Request("http://localhost/s4/submit", {
              method: "POST",
              headers: { origin: "https://evil.example", authorization: "Bearer s4-tok" },
            }),
          )
        ).body,
      ).toBe("s4-ok");
      expect(
        (
          await check(
            "s4 both fail",
            new Request("http://localhost/s4/submit", {
              method: "POST",
              headers: { origin: "https://evil.example" },
            }),
          )
        ).status,
      ).toBe(401);

      // 5. some(except(cond, customGuard), every(customGuard1, customGuard2))
      expect((await check("s5 deny", new Request("http://localhost/s5/data"))).status).toBe(401);
      expect(
        (
          await check(
            "s5 bypass open",
            new Request("http://localhost/s5/data", { headers: { "x-open": "1" } }),
          )
        ).body,
      ).toBe("s5-ok");
      expect(
        (
          await check(
            "s5 first ok",
            new Request("http://localhost/s5/data", { headers: { "x-first": "1" } }),
          )
        ).body,
      ).toBe("s5-ok");
      expect(
        (
          await check(
            "s5 every partial fail",
            new Request("http://localhost/s5/data", { headers: { "x-a": "1" } }),
          )
        ).status,
      ).toBe(401);
      expect(
        (
          await check(
            "s5 every both ok",
            new Request("http://localhost/s5/data", { headers: { "x-a": "1", "x-b": "1" } }),
          )
        ).body,
      ).toBe("s5-ok");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses some() branches with c.set() and outer c.get() Zero-Context with Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/combine-some-setvar-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;

    const src = `
import { Hono } from "hono";
import { some, except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { HTTPException } from "hono/http-exception";

const app = new Hono<{
  Variables: {
    role?: string;
    token?: string;
    actor?: string;
    tenant?: string;
    trace?: string;
  };
}>();

// 1. Custom throwing guard with c.set() + bearerAuth({ verifyToken: (t, c) => { c.set(...); return ...; } })
app.use(
  "/sv1/*",
  some(
    async (c, next) => {
      const k = c.req.header("x-api-key");
      if (k !== "k-123") throw new HTTPException(401, { message: "bad-key" });
      c.set("role", "apikey");
      await next();
    },
    bearerAuth({
      verifyToken: (t, c) => {
        if (t !== "tok-ok") return false;
        c.set("role", "bearer");
        c.set("token", t);
        return true;
      },
    }),
  ),
);
app.get("/sv1/whoami", (c) => c.json({ role: c.get("role"), token: c.get("token") }));

// 2. basicAuth({ verifyUser, onAuthSuccess: (c, user) => c.set(...) }) + custom guard with c.set()
app.use(
  "/sv2/*",
  some(
    basicAuth({
      verifyUser: (u, p) => u === "alice" && p === "secret",
      onAuthSuccess: (c, user) => {
        c.set("actor", \`basic:\${user}\`);
      },
    }),
    async (c, next) => {
      const k = c.req.header("x-key");
      if (k !== "k2") throw new HTTPException(401, { message: "need-key" });
      c.set("actor", "key:k2");
      await next();
    },
  ),
);
app.get("/sv2/me", (c) => c.json({ actor: c.get("actor") }));

// 3. Outer c.set() shadowing + reading outer c.get() inside some() + partial c.set() before throw parity
app.use("/sv3/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "public");
  c.set("role", "base");
  await next();
});
app.use(
  "/sv3/*",
  some(
    async (c, next) => {
      const t = c.get("tenant");
      c.set("trace", \`tried:\${t}\`);
      if (c.req.header("x-admin") !== t) {
        throw new HTTPException(401, { message: "not-admin" });
      }
      c.set("role", \`admin:\${t}\`);
      await next();
    },
    async (c, next) => {
      if (c.req.header("x-guest") !== "1") {
        throw new HTTPException(401, { message: "not-guest" });
      }
      await next();
    },
  ),
);
app.get("/sv3/info", (c) =>
  c.json({ tenant: c.get("tenant"), role: c.get("role"), trace: c.get("trace") }),
);

// 4. Nested except() inside some() with c.set()
app.use(
  "/sv4/*",
  some(
    except(
      (c) => c.req.header("x-anon") === "1",
      async (c, next) => {
        if (c.req.header("x-secret") !== "s4") {
          throw new HTTPException(401, { message: "no-s4" });
        }
        c.set("role", "secret");
        await next();
      },
    ),
    bearerAuth({ token: "fallback-s4" }),
  ),
);
app.get("/sv4/check", (c) => c.json({ role: c.get("role") }));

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
      expect(compiled).not.toContain('from "hono/combine"');
      expect(compiled).not.toContain('from "hono/bearer-auth"');
      expect(compiled).not.toContain('from "hono/basic-auth"');

      const honoMod = await import(`${srcPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?t=${Date.now()}`);

      const check = async (label: string, req: Request) => {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("www-authenticate"), `${label} www-authenticate`).toBe(
          hRes.headers.get("www-authenticate"),
        );
        const hBody = await hRes.text();
        const pBody = await pRes.text();
        expect(pBody, `${label} body`).toBe(hBody);
        return { status: pRes.status, body: pBody };
      };

      // 1. sv1
      expect(
        (
          await check(
            "sv1 apikey ok",
            new Request("http://localhost/sv1/whoami", { headers: { "x-api-key": "k-123" } }),
          )
        ).body,
      ).toBe('{"role":"apikey"}');
      expect(
        (
          await check(
            "sv1 bearer ok",
            new Request("http://localhost/sv1/whoami", {
              headers: { authorization: "Bearer tok-ok" },
            }),
          )
        ).body,
      ).toBe('{"role":"bearer","token":"tok-ok"}');
      expect(
        (await check("sv1 deny", new Request("http://localhost/sv1/whoami"))).status,
      ).toBe(401);

      // 2. sv2
      const goodBasic = `Basic ${Buffer.from("alice:secret").toString("base64")}`;
      expect(
        (
          await check(
            "sv2 basic ok",
            new Request("http://localhost/sv2/me", { headers: { authorization: goodBasic } }),
          )
        ).body,
      ).toBe('{"actor":"basic:alice"}');
      expect(
        (
          await check(
            "sv2 key ok",
            new Request("http://localhost/sv2/me", { headers: { "x-key": "k2" } }),
          )
        ).body,
      ).toBe('{"actor":"key:k2"}');
      expect((await check("sv2 deny", new Request("http://localhost/sv2/me"))).status).toBe(401);

      // 3. sv3
      expect(
        (
          await check(
            "sv3 admin ok",
            new Request("http://localhost/sv3/info", {
              headers: { "x-tenant": "acme", "x-admin": "acme" },
            }),
          )
        ).body,
      ).toBe('{"tenant":"acme","role":"admin:acme","trace":"tried:acme"}');
      expect(
        (
          await check(
            "sv3 guest ok preserves outer role and branch1 trace",
            new Request("http://localhost/sv3/info", {
              headers: { "x-tenant": "acme", "x-guest": "1" },
            }),
          )
        ).body,
      ).toBe('{"tenant":"acme","role":"base","trace":"tried:acme"}');
      expect((await check("sv3 deny", new Request("http://localhost/sv3/info"))).status).toBe(401);

      // 4. sv4
      expect(
        (
          await check(
            "sv4 anon bypass",
            new Request("http://localhost/sv4/check", { headers: { "x-anon": "1" } }),
          )
        ).body,
      ).toBe("{}");
      expect(
        (
          await check(
            "sv4 secret ok",
            new Request("http://localhost/sv4/check", { headers: { "x-secret": "s4" } }),
          )
        ).body,
      ).toBe('{"role":"secret"}');
      expect(
        (
          await check(
            "sv4 bearer fallback ok",
            new Request("http://localhost/sv4/check", {
              headers: { authorization: "Bearer fallback-s4" },
            }),
          )
        ).body,
      ).toBe("{}");
      expect((await check("sv4 deny", new Request("http://localhost/sv4/check"))).status).toBe(401);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Cycle 86: except(cond, customMw) with pre-next c.header, setCookie, early HTTPException/guard, and post-next fuses Zero-Context with Hono v5 parity", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./dist/combine-except-pre-hdr-guard", import.meta.url).pathname;
    const entry = `${dir}/app.ts`;
    const out = `${dir}/app.out.js`;
    const bin = new URL("../../target/release/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { except } from "hono/combine";
import { HTTPException } from "hono/http-exception";
import { setCookie } from "hono/cookie";

const app = new Hono();

// 1. Predicate except() + local const + dynamic pre-next c.header + early c.json guard
app.use(
  "/b/*",
  except((c) => c.req.header("x-skip") === "1", async (c, next) => {
    const trace = c.req.header("x-id") ?? "none";
    c.header("X-Trace", trace);
    if (!c.req.header("x-key")) {
      return c.json({ err: "denied" }, 403);
    }
    await next();
  })
);

// 2. Static path except() + setCookie + early HTTPException + post-next c.header
app.use(
  "/c/*",
  except("/c/open", async (c, next) => {
    setCookie(c, "seen", "1");
    if (!c.req.header("x-key")) {
      throw new HTTPException(401, { message: "cookie+err" });
    }
    await next();
    c.header("X-Post", "after");
  })
);

// 3. Predicate except() + pure pre-next static c.header + setCookie (no guard), plus outer layer
app.use("/d/*", async (c, next) => {
  c.header("X-Layer", "outer");
  await next();
});
app.use(
  "/d/*",
  except((c) => c.req.header("x-skip") === "1", async (c, next) => {
    c.header("X-Layer", "inner");
    c.header("X-Pre", "from-mw");
    setCookie(c, "c1", "v1");
    await next();
  })
);

// 4. Nested except(pred1, except(pred2, customMw)) with pre-next header + early HTTPException
app.use(
  "/e/*",
  except(
    (c) => c.req.header("x-skip1") === "1",
    except(
      (c) => c.req.header("x-skip2") === "1",
      async (c, next) => {
        c.header("X-Nested", "active");
        if (!c.req.header("x-key")) {
          throw new HTTPException(401, { message: "nested-deny" });
        }
        await next();
      }
    )
  )
);

app.get("/b/item", (c) => c.text("b-item"));
app.get("/c/open", (c) => c.text("c-open"));
app.get("/c/priv", (c) => c.text("c-priv"));
app.get("/d/keep", (c) => c.text("d-keep"));
app.get("/d/override", (c) => {
  c.header("X-Pre", "from-handler");
  setCookie(c, "c2", "v2");
  return c.text("d-override");
});
app.get("/e/item", (c) => c.text("e-item"));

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
      expect(code).not.toContain("hono/cookie");

      const { default: pyrisApp } = await import(`${out}?t=${Date.now()}`);
      const { default: honoApp } = await import(`${entry}?t=${Date.now()}`);

      const sortedHeaders = (r: Response) => {
        const entries = [...r.headers.entries()]
          .filter(([k]) => k !== "content-type")
          .sort((a, b) =>
            a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
          );
        const ct = (r.headers.get("content-type") ?? "text/plain")
          .toLowerCase()
          .replace(/;\s*charset=utf-8/i, "");
        return [...entries, ["content-type", ct]];
      };

      const check = async (label: string, req: Request) => {
        const pRes = await pyrisApp.fetch(req.clone());
        const hRes = await honoApp.fetch(req.clone());
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(sortedHeaders(pRes), `${label} headers`).toEqual(sortedHeaders(hRes));
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      };

      // Case 1: /b/*
      await check("b deny", new Request("http://localhost/b/item", { headers: { "x-id": "t1" } }));
      await check("b allow", new Request("http://localhost/b/item", { headers: { "x-id": "t2", "x-key": "ok" } }));
      await check("b skip", new Request("http://localhost/b/item", { headers: { "x-id": "t3", "x-skip": "1" } }));
      await check("b HEAD", new Request("http://localhost/b/item", { method: "HEAD", headers: { "x-key": "ok" } }));

      // Case 2: /c/*
      await check("c open", new Request("http://localhost/c/open"));
      await check("c priv deny", new Request("http://localhost/c/priv"));
      await check("c priv allow", new Request("http://localhost/c/priv", { headers: { "x-key": "ok" } }));

      // Case 3: /d/*
      await check("d keep active", new Request("http://localhost/d/keep"));
      await check("d keep skip", new Request("http://localhost/d/keep", { headers: { "x-skip": "1" } }));
      await check("d override active", new Request("http://localhost/d/override"));
      await check("d override skip", new Request("http://localhost/d/override", { headers: { "x-skip": "1" } }));
      await check("d 404 active", new Request("http://localhost/d/missing"));
      await check("d 404 skip", new Request("http://localhost/d/missing", { headers: { "x-skip": "1" } }));

      // Case 4: /e/*
      await check("e deny", new Request("http://localhost/e/item"));
      await check("e allow", new Request("http://localhost/e/item", { headers: { "x-key": "ok" } }));
      await check("e skip1", new Request("http://localhost/e/item", { headers: { "x-skip1": "1" } }));
      await check("e skip2", new Request("http://localhost/e/item", { headers: { "x-skip2": "1" } }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
