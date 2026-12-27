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
});
