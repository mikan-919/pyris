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
});
