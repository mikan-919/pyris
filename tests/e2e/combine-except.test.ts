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
});
