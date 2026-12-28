import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";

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

      const buildProc = Bun.spawnSync(
        ["cargo", "run", "-q", "-p", "pyris-cli", "--", "build", appPath, "--fail-on-fallback", "-o", outJsPath],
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
});
