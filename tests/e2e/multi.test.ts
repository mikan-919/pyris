import { describe, expect, test } from "bun:test";
import honoApp from "./multi/index";
import app from "./multi/dist/index.js";

async function assertMultiParity(path: string, init?: RequestInit) {
  const hRes = await honoApp.request(path, init);
  const pRes = await app.request(path, init);
  const hText = await hRes.text();
  const pText = await pRes.text();
  expect(pRes.status).toBe(hRes.status);
  expect(pText).toBe(hText);
  hRes.headers.forEach((v, k) => {
    const lk = k.toLowerCase();
    if (lk === "content-type" && v.startsWith("application/json")) {
      expect(pRes.headers.get(k)?.startsWith("application/json")).toBe(true);
    } else if (lk !== "set-cookie") {
      expect(pRes.headers.get(k)).toBe(v);
    }
  });
  expect(pRes.headers.getSetCookie()).toEqual(hRes.headers.getSetCookie());
  return pRes;
}

describe("Pyris Phase 2: cross-file route() & extended Hono semantics", () => {
  test("3-level nested cross-file route() with default export & scoped middleware", async () => {
    const res = await app.request("/api/users");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ scope: "users", items: ["alice", "bob"] });
    expect(res.headers.get("x-api")).toBe("v1");
    expect(res.headers.get("x-scope")).toBe("users");

    const one = await app.request("/api/users/42");
    expect(one.status).toBe(200);
    expect(await one.text()).toBe("users:42");
    expect(one.headers.get("x-scope")).toBe("users");
  });

  test("named export sub-app & lexical scope isolation (no helper name collision)", async () => {
    const list = await app.request("/api/posts");
    expect(list.status).toBe(200);
    expect(await list.json()).toEqual({ scope: "posts", count: 2 });
    expect(list.headers.get("x-api")).toBe("v1");
    expect(list.headers.get("x-scope")).toBeNull();

    const one = await app.request("/api/posts/7");
    expect(one.status).toBe(200);
    expect(await one.text()).toBe("posts#7");
  });

  test("strict: false matches both with and without trailing slash", async () => {
    const r1 = await app.request("/api/users/");
    expect(r1.status).toBe(200);
    expect(await r1.json()).toEqual({ scope: "users", items: ["alice", "bob"] });

    const r2 = await app.request("/api/posts/7/");
    expect(r2.status).toBe(200);
    expect(await r2.text()).toBe("posts#7");
  });

  test("c.header(..., { append: true }) appends multiple Set-Cookie headers", async () => {
    const res = await app.request("/cookies");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("cookies-set");
    const cookies = res.headers.getSetCookie();
    expect(cookies).toEqual(["a=1", "b=2"]);
  });

  test("c.req.queries() returns all repeated query parameter values", async () => {
    const res = await app.request("/tags?tag=rust&tag=hono&tag=aot");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ tags: ["rust", "hono", "aot"] });
  });

  test("c.req.param() with no arguments returns all params", async () => {
    const res = await app.request("/orgs/pyris/teams/core");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ org: "pyris", team: "core" });
  });

  test("c.html() returns text/html response", async () => {
    const res = await app.request("/page");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(await res.text()).toBe("<h1>Pyris</h1>");
  });

  test("barrel re-exported sub-apps (`export { a as b }`, `export { default as c }`, `export *`) match Hono v5", async () => {
    const cList = await assertMultiParity("/api/comments");
    expect(cList.status).toBe(200);
    expect(cList.headers.get("x-api")).toBe("v1");
    expect(cList.headers.get("x-scope")).toBe("comments");

    const cItem = await assertMultiParity("/api/comments/99");
    expect(cItem.status).toBe(200);
    expect(cItem.headers.get("x-scope")).toBe("comments");

    const tList = await assertMultiParity("/api/tags");
    expect(tList.status).toBe(200);
    expect(tList.headers.get("x-api")).toBe("v1");

    const hPing = await assertMultiParity("/api/health/ping");
    expect(hPing.status).toBe(200);
    expect(hPing.headers.get("x-api")).toBe("v1");
  });

  test("sub-router specific onError boundaries across cross-file, 3-level nested, and single-file app.route()", async () => {
    const okRes = await assertMultiParity("/err-sub/ok");
    expect(okRes.status).toBe(200);

    const syncBoom = await assertMultiParity("/err-sub/boom");
    expect(syncBoom.status).toBe(502);

    const asyncBoom = await assertMultiParity("/err-sub/async-boom");
    expect(asyncBoom.status).toBe(502);

    const preMwBoom = await assertMultiParity("/err-sub/ok", {
      headers: { "x-sub-pre-throw": "1" },
    });
    expect(preMwBoom.status).toBe(502);

    const postMwBoom = await assertMultiParity("/err-sub/ok", {
      headers: { "x-sub-post-throw": "1" },
    });
    expect(postMwBoom.status).toBe(502);

    const escalated = await assertMultiParity("/err-sub/escalate");
    expect(escalated.status).toBe(500);

    const deepBoom = await assertMultiParity("/err-sub/deep/boom");
    expect(deepBoom.status).toBe(503);

    const deepToSub = await assertMultiParity("/err-sub/deep/escalate");
    expect(deepToSub.status).toBe(502);

    const nfPreBoom = await assertMultiParity("/err-sub/missing-404", {
      headers: { "x-sub-pre-throw": "1" },
    });
    expect(nfPreBoom.status).toBe(502);

    const parentFallthrough = await assertMultiParity("/err-sub/parent-fallthrough");
    expect(parentFallthrough.status).toBe(500);

    const inlineBoom = await assertMultiParity("/inline-err/boom");
    expect(inlineBoom.status).toBe(502);

    const inlineRethrow = await assertMultiParity("/inline-err/rethrow");
    expect(inlineRethrow.status).toBe(500);
  });

  test("fuses cross-file relative-imported plain export const/function/default handlers, middlewares & barrel re-exports into Zero-Context AOT", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./.tmp-cross-file-handlers", import.meta.url).pathname;
    const bin = new URL("../../target/release/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        `${dir}/mw.ts`,
        `export const traceMw = async (c: any, next: any) => {
  c.header("X-Trace", c.req.header("x-req-id") ?? "none");
  await next();
};
export async function adminGuard(c: any, next: any) {
  if (c.req.header("x-admin") !== "1") {
    return c.json({ error: "forbidden" }, 403);
  }
  c.header("X-Admin", "yes");
  await next();
}
export const isPublic = (c: any) => c.req.header("x-pub") === "1";
async function postAudit(c: any, next: any) {
  await next();
  c.header("X-Audited", "cross");
}
export { postAudit };
`,
      );
      writeFileSync(
        `${dir}/handlers.ts`,
        `export const getPing = (c: any) => c.text("pong-cross");
export function getUser(c: any) {
  return c.json({ id: c.req.param("id"), from: "cross-fn" });
}
export const customNotFound = (c: any) => c.json({ missing: c.req.path }, 404);
export default (c: any) => c.text("default-cross-ok");
`,
      );
      writeFileSync(
        `${dir}/barrel.ts`,
        `export { traceMw, adminGuard, postAudit } from "./mw";
export * from "./handlers";
`,
      );
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.out.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { every, except } from "hono/combine";
import { traceMw, adminGuard, postAudit, getPing, getUser, customNotFound } from "./barrel";
import { isPublic } from "./mw";
import defaultHandler from "./handlers";

const app = new Hono();
app.use("*", every(traceMw, postAudit));
app.use("/admin/*", except([isPublic, "/admin/open"], adminGuard));
app.get("/ping", getPing);
app.get("/admin/users/:id", getUser);
app.get("/admin/open", (c) => c.text("open-ok"));
app.get("/def", defaultHandler);
app.notFound(customNotFound);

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
      expect(code).not.toContain("./barrel");
      expect(code).not.toContain("./mw");
      expect(code).not.toContain("./handlers");
      expect(code).not.toContain("hono/combine");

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

      await check("ping", new Request("http://localhost/ping", { headers: { "x-req-id": "r1" } }));
      await check("ping HEAD", new Request("http://localhost/ping", { method: "HEAD", headers: { "x-req-id": "r2" } }));
      await check("admin denied", new Request("http://localhost/admin/users/7"));
      await check("admin ok", new Request("http://localhost/admin/users/7", { headers: { "x-admin": "1", "x-req-id": "r3" } }));
      await check("admin bypass pred", new Request("http://localhost/admin/users/7", { headers: { "x-pub": "1" } }));
      await check("admin bypass path", new Request("http://localhost/admin/open"));
      await check("default export", new Request("http://localhost/def"));
      await check("notFound", new Request("http://localhost/missing"));
      await check("notFound HEAD", new Request("http://localhost/missing", { method: "HEAD" }));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses cross-file relative-imported official middleware factory & hono/combine bindings into Zero-Context AOT", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./.tmp-cross-official-mw", import.meta.url).pathname;
    const bin = new URL("../../target/release/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        `${dir}/mw.ts`,
        `import { cors as myCors } from "hono/cors";
import { poweredBy } from "hono/powered-by";
import { bearerAuth } from "hono/bearer-auth";
import { every, except } from "hono/combine";

export const apiCors = myCors({ origin: "https://app.example.com" });
const apiPowered = poweredBy({ serverName: "PyrisCross" });
export const apiAuth = bearerAuth({ token: "secret-123" });
const isHealth = (c: any) => c.req.path === "/api/health";
export const apiPipeline = every(apiCors, except(isHealth, apiAuth), apiPowered);
export default poweredBy({ serverName: "PyrisDefault" });
`,
      );
      writeFileSync(
        `${dir}/barrel.ts`,
        `export { apiPipeline } from "./mw";
`,
      );
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.out.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { apiPipeline } from "./barrel";
import defaultPowered from "./mw";

const app = new Hono();
app.use("/api/*", apiPipeline);
app.use("/pub/*", defaultPowered);
app.get("/api/health", (c) => c.text("healthy"));
app.get("/api/secret", (c) => c.json({ ok: true }));
app.get("/pub/hello", (c) => c.text("hello-pub"));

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
      expect(code).not.toContain("./barrel");
      expect(code).not.toContain("./mw");
      expect(code).not.toContain("hono/cors");
      expect(code).not.toContain("hono/powered-by");
      expect(code).not.toContain("hono/bearer-auth");
      expect(code).not.toContain("hono/combine");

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

      await check(
        "cors preflight",
        new Request("http://localhost/api/secret", {
          method: "OPTIONS",
          headers: { Origin: "https://app.example.com", "Access-Control-Request-Method": "GET" },
        }),
      );
      await check(
        "health exempt",
        new Request("http://localhost/api/health", {
          headers: { Origin: "https://app.example.com" },
        }),
      );
      await check("secret 401", new Request("http://localhost/api/secret"));
      await check(
        "secret 200",
        new Request("http://localhost/api/secret", {
          headers: {
            Authorization: "Bearer secret-123",
            Origin: "https://app.example.com",
          },
        }),
      );
      await check("pub default export", new Request("http://localhost/pub/hello"));
      await check("api 404 unauthorized", new Request("http://localhost/api/missing"));
      await check(
        "api 404 authorized",
        new Request("http://localhost/api/missing", {
          headers: { Authorization: "Bearer secret-123" },
        }),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("cross-file export const config constants fold into Zero-Context official middlewares and prune unused imports", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./.tmp-cross-const", import.meta.url).pathname;
    const bin = new URL("../../target/release/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        `${dir}/config.ts`,
        `const KB = 1024;
export const MAX_BODY = 2 * KB;
export const API_TOKEN = "secret-c93";
export const ALLOWED_ORIGINS = ["https://app.example.com", "https://admin.example.com"];
export const SERVER_NAME = "Pyris-Config";
export default "Pyris-Realm";
`,
      );
      writeFileSync(
        `${dir}/barrel.ts`,
        `export { API_TOKEN, ALLOWED_ORIGINS } from "./config";
export * from "./config";
`,
      );
      writeFileSync(
        `${dir}/runtime-const.ts`,
        `export const RUNTIME_TAG = "v93-live";
`,
      );
      writeFileSync(
        `${dir}/sub.ts`,
        `import { Hono } from "hono";
import { bearerAuth } from "hono/bearer-auth";
import { API_TOKEN } from "./config";

const sub = new Hono();
sub.use("/*", bearerAuth({ token: API_TOKEN }));
sub.get("/item", (c) => c.json({ sub: true }));
export default sub;
`,
      );
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.out.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { cors } from "hono/cors";
import { bearerAuth } from "hono/bearer-auth";
import { poweredBy } from "hono/powered-by";
import { bodyLimit } from "hono/body-limit";
import DEFAULT_REALM from "./config";
import { API_TOKEN, ALLOWED_ORIGINS, MAX_BODY, SERVER_NAME } from "./barrel";
import { RUNTIME_TAG } from "./runtime-const";
import sub from "./sub";

const app = new Hono();
app.use("/api/*", poweredBy({ serverName: SERVER_NAME }));
app.use("/api/*", cors({ origin: ALLOWED_ORIGINS }));
app.use("/api/*", bodyLimit({ maxSize: MAX_BODY }));
app.use("/api/*", bearerAuth({ token: API_TOKEN, realm: DEFAULT_REALM }));
app.get("/api/info", (c) => c.json({ ok: true, tag: RUNTIME_TAG }));
app.post("/api/upload", async (c) => c.text(await c.req.text()));
app.route("/sub", sub);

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
      expect(code).not.toContain("./barrel");
      expect(code).not.toContain("./config");
      expect(code).toContain("./runtime-const");
      expect(code).not.toContain("hono/cors");
      expect(code).not.toContain("hono/powered-by");
      expect(code).not.toContain("hono/bearer-auth");
      expect(code).not.toContain("hono/body-limit");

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

      await check(
        "cors preflight allowed",
        new Request("http://localhost/api/info", {
          method: "OPTIONS",
          headers: { Origin: "https://admin.example.com", "Access-Control-Request-Method": "GET" },
        }),
      );
      await check("api 401 default realm", new Request("http://localhost/api/info"));
      await check(
        "api 200 with runtime tag",
        new Request("http://localhost/api/info", {
          headers: {
            Authorization: "Bearer secret-c93",
            Origin: "https://app.example.com",
          },
        }),
      );
      await check(
        "api 413 bodyLimit exceeded",
        new Request("http://localhost/api/upload", {
          method: "POST",
          headers: {
            Authorization: "Bearer secret-c93",
            "Content-Type": "text/plain",
          },
          body: "x".repeat(2049),
        }),
      );
      await check("sub 401", new Request("http://localhost/sub/item"));
      await check(
        "sub 200",
        new Request("http://localhost/sub/item", {
          headers: { Authorization: "Bearer secret-c93" },
        }),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("cross-file mw module fuses official factories & hono/combine using local and imported config consts into Zero-Context AOT", async () => {
    const { mkdirSync, writeFileSync, readFileSync, rmSync } = await import("node:fs");
    const dir = new URL("./.tmp-cross-mw-const", import.meta.url).pathname;
    const bin = new URL("../../target/release/pyris", import.meta.url).pathname;
    mkdirSync(dir, { recursive: true });
    try {
      writeFileSync(
        `${dir}/config.ts`,
        `const KB = 1024;
export const API_TOKEN = "secret-c94";
export const ALLOWED_ORIGINS = ["https://app.example.com", "https://admin.example.com"];
export const MAX_BODY = 2 * KB;
export const SERVER_NAME = "Pyris-MW-Config";
`,
      );
      writeFileSync(
        `${dir}/mw.ts`,
        `import { cors } from "hono/cors";
import { bearerAuth } from "hono/bearer-auth";
import { poweredBy } from "hono/powered-by";
import { bodyLimit } from "hono/body-limit";
import { every, except } from "hono/combine";
import { API_TOKEN, ALLOWED_ORIGINS, MAX_BODY, SERVER_NAME } from "./config";

const REALM = "Pyris-API";
const HEALTH_PATH = "/api/health";

export const apiCors = cors({ origin: ALLOWED_ORIGINS });
export const apiPowered = poweredBy({ serverName: SERVER_NAME });
export const apiLimit = bodyLimit({ maxSize: MAX_BODY });
export const apiAuth = bearerAuth({ token: API_TOKEN, realm: REALM });
export const apiPipeline = every(apiLimit, except(HEALTH_PATH, apiAuth), apiPowered);
`,
      );
      const entry = `${dir}/app.ts`;
      const out = `${dir}/app.out.js`;
      writeFileSync(
        entry,
        `import { Hono } from "hono";
import { apiCors, apiPipeline } from "./mw";

const app = new Hono();
app.use("/api/*", apiCors);
app.use("/api/*", apiPipeline);
app.get("/api/health", (c) => c.text("healthy-c94"));
app.post("/api/secret", async (c) => c.json({ ok: true, len: (await c.req.text()).length }));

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
      expect(code).not.toContain("./mw");
      expect(code).not.toContain("./config");
      expect(code).not.toContain("hono/cors");
      expect(code).not.toContain("hono/powered-by");
      expect(code).not.toContain("hono/bearer-auth");
      expect(code).not.toContain("hono/body-limit");
      expect(code).not.toContain("hono/combine");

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

      await check(
        "cors preflight",
        new Request("http://localhost/api/secret", {
          method: "OPTIONS",
          headers: { Origin: "https://admin.example.com", "Access-Control-Request-Method": "POST" },
        }),
      );
      await check(
        "health exempt",
        new Request("http://localhost/api/health", {
          headers: { Origin: "https://app.example.com" },
        }),
      );
      await check("secret 401 with local realm", new Request("http://localhost/api/secret", { method: "POST", body: "hi" }));
      await check(
        "secret 413 bodyLimit exceeded",
        new Request("http://localhost/api/secret", {
          method: "POST",
          headers: { Authorization: "Bearer secret-c94", "Content-Type": "text/plain" },
          body: "x".repeat(2049),
        }),
      );
      await check(
        "secret 200",
        new Request("http://localhost/api/secret", {
          method: "POST",
          headers: {
            Authorization: "Bearer secret-c94",
            Origin: "https://app.example.com",
            "Content-Type": "text/plain",
          },
          body: "hello",
        }),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
