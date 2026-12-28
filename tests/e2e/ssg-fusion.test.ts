import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";

describe("hono/ssg Zero-Context AOT fusion (ssgParams, disableSSG, onlySSG, isSSGContext)", () => {
  test("compiles with --fail-on-fallback, prunes hono/ssg import, and matches Hono v5 identically", async () => {
    const dir = mkdtempSync(new URL("./dist/ssg-fusion-", import.meta.url).pathname);
    try {
      const appSrc = `
import { Hono } from "hono";
import { ssgParams, disableSSG, onlySSG, isSSGContext } from "hono/ssg";
import { except } from "hono/combine";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();

// 1. ssgParams with static array on dynamic route
app.get(
  "/posts/:id",
  ssgParams([{ id: "hello" }, { id: "world" }]),
  (c) => c.json({ id: c.req.param("id"), ssg: isSSGContext(c) })
);

// 2. ssgParams with sync 0-arg callback
app.get(
  "/tags/:tag",
  ssgParams(() => [{ tag: "rust" }, { tag: "hono" }]),
  (c) => c.text(\`tag:\${c.req.param("tag")}\`)
);

// 3. ssgParams with async 0-arg callback
app.get(
  "/async/:slug",
  ssgParams(async () => [{ slug: "a" }, { slug: "b" }]),
  (c) => c.text(\`async:\${c.req.param("slug")}\`)
);

// 4. disableSSG()
app.get("/api/live", disableSSG(), (c) => c.json({ live: true, ssg: isSSGContext(c) }));

// 5. onlySSG()
app.get("/build-info", onlySSG(), (c) => c.text("ssg-only-ok"));

// 6. isSSGContext(c) inside handler branch & hono/combine except() predicate
app.use("/protected/*", except((c) => isSSGContext(c), bearerAuth({ token: "s3cr3t" })));
app.get("/protected/page", (c) => {
  if (isSSGContext(c)) {
    return c.text("prerendered");
  }
  return c.text("runtime-authed");
});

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

      const compiled = readFileSync(outJsPath, "utf8");
      expect(compiled).not.toContain('from "hono/ssg"');
      expect(compiled).not.toContain("from 'hono/ssg'");

      const honoMod = await import(`${appPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outJsPath}?t=${Date.now()}`);

      const ssgEnv = { HONO_SSG_CONTEXT: true };
      const normalEnv = {};

      const cases: [string, () => Request, Record<string, unknown>][] = [
        // ssgParams concrete requests (normal & SSG)
        ["posts-concrete-normal", () => new Request("http://localhost/posts/hello"), normalEnv],
        ["posts-concrete-ssg", () => new Request("http://localhost/posts/hello"), ssgEnv],
        // ssgParams dynamic route discovery requests (must return 404 & attach request.ssgParams)
        ["posts-dynamic-discovery", () => new Request("http://localhost/posts/:id"), ssgEnv],
        ["tags-concrete", () => new Request("http://localhost/tags/rust"), ssgEnv],
        ["tags-dynamic-discovery", () => new Request("http://localhost/tags/:tag"), ssgEnv],
        ["async-concrete", () => new Request("http://localhost/async/a"), ssgEnv],
        ["async-dynamic-discovery", () => new Request("http://localhost/async/:slug"), ssgEnv],
        // disableSSG
        ["disable-ssg-normal", () => new Request("http://localhost/api/live"), normalEnv],
        ["disable-ssg-in-ssg", () => new Request("http://localhost/api/live"), ssgEnv],
        // onlySSG
        ["only-ssg-normal", () => new Request("http://localhost/build-info"), normalEnv],
        ["only-ssg-in-ssg", () => new Request("http://localhost/build-info"), ssgEnv],
        // isSSGContext + except()
        ["protected-normal-unauth", () => new Request("http://localhost/protected/page"), normalEnv],
        [
          "protected-normal-auth",
          () =>
            new Request("http://localhost/protected/page", {
              headers: { authorization: "Bearer s3cr3t" },
            }),
          normalEnv,
        ],
        ["protected-ssg-bypass", () => new Request("http://localhost/protected/page"), ssgEnv],
      ];

      for (const [label, makeReq, env] of cases) {
        const hReq = makeReq() as Request & { ssgParams?: unknown };
        const pReq = makeReq() as Request & { ssgParams?: unknown };
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(hReq, env),
          pyrisMod.default.fetch(pReq, env),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
        expect(
          pRes.headers.get("x-hono-disable-ssg"),
          `${label} x-hono-disable-ssg`,
        ).toBe(hRes.headers.get("x-hono-disable-ssg"));
        expect(pReq.ssgParams, `${label} request.ssgParams`).toEqual(hReq.ssgParams);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("safely falls back when ssgParams takes a context-dependent (c) => ... callback", async () => {
    const dir = mkdtempSync(new URL("./dist/ssg-fallback-", import.meta.url).pathname);
    try {
      const appSrc = `
import { Hono } from "hono";
import { ssgParams } from "hono/ssg";

const app = new Hono();
app.get(
  "/ctx/:id",
  ssgParams((c) => [{ id: c.req.header("x-seed") ?? "default" }]),
  (c) => c.text(c.req.param("id"))
);

export default app;
`;
      const appPath = `${dir}/app.ts`;
      const outJsPath = `${dir}/app.compiled.js`;
      writeFileSync(appPath, appSrc);

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const buildProc = Bun.spawnSync([pyrisBin, "build", appPath, "-o", outJsPath], {
        cwd: process.cwd(),
      });
      expect(buildProc.exitCode).toBe(0);

      const honoMod = await import(`${appPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outJsPath}?t=${Date.now()}`);

      const hReq = new Request("http://localhost/ctx/:id", {
        headers: { "x-seed": "seeded" },
      }) as Request & { ssgParams?: unknown };
      const pReq = new Request("http://localhost/ctx/:id", {
        headers: { "x-seed": "seeded" },
      }) as Request & { ssgParams?: unknown };

      const [hRes, pRes] = await Promise.all([
        honoMod.default.fetch(hReq, { HONO_SSG_CONTEXT: true }),
        pyrisMod.default.fetch(pReq, { HONO_SSG_CONTEXT: true }),
      ]);
      expect(pRes.status).toBe(hRes.status);
      expect(pReq.ssgParams).toEqual([{ id: "seeded" }]);
      expect(pReq.ssgParams).toEqual(hReq.ssgParams);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
