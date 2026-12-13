import { describe, expect, test } from "bun:test";
import app from "./dist/hono-api.js";

describe("Pyris Step 1: Real-world Hono API compatibility", () => {
  test("hono/validator validates JSON and populates c.req.valid()", async () => {
    const bad = await app.request("/validated", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ title: "" }),
    });
    expect(bad.status).toBe(400);
    expect(await bad.json()).toEqual({ error: "title required" });

    const ok = await app.request("/validated", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ title: "  Pyris  " }),
    });
    expect(ok.status).toBe(201);
    expect(await ok.json()).toEqual({ saved: "Pyris" });
  });

  test("hono/cookie setCookie, getCookie, and deleteCookie", async () => {
    const s = await app.request("/cookie/set");
    expect(s.status).toBe(200);
    expect(s.headers.get("set-cookie")).toContain("session=abc123");
    expect(s.headers.get("set-cookie")).toContain("HttpOnly");

    const r = await app.request("/cookie/read", {
      headers: { cookie: "session=abc123; other=1" },
    });
    expect(await r.json()).toEqual({ session: "abc123" });

    const d = await app.request("/cookie/delete");
    expect(d.status).toBe(200);
    expect(d.headers.get("set-cookie")).toContain("Max-Age=0");

    // Round 16: hono/cookie inlined Zero-Context & import pruned
    const compiled = await Bun.file(new URL("./dist/hono-api.js", import.meta.url)).text();
    expect(compiled).not.toContain("hono/cookie");
    expect(compiled).toContain("__pyris_get_cookie");
  });

  test("c.req.parseBody() parses application/x-www-form-urlencoded", async () => {
    const res = await app.request("/form", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "user=mikan&role=admin",
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ user: "mikan", role: "admin" });
  });

  test("URL-encoded path params are automatically decoded", async () => {
    const r1 = await app.request("/greet/hello%20world");
    expect(await r1.text()).toBe("hi hello world");

    const r2 = await app.request("/greet/%E3%81%93%E3%82%93%E3%81%AB%E3%81%A1%E3%81%AF");
    expect(await r2.text()).toBe("hi こんにちは");
  });

  test("compound segments: /files/:name.:ext and /items/item-:id{[0-9]+}", async () => {
    const f = await app.request("/files/report.pdf");
    expect(f.status).toBe(200);
    expect(await f.json()).toEqual({ name: "report", ext: "pdf" });

    const ok = await app.request("/items/item-42");
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ itemId: 42 });

    const miss = await app.request("/items/item-abc");
    expect(miss.status).toBe(404);
  });

  test("Round 20: Zero-Context HTTPException & interleaved async guards + import pruning", async () => {
    const unauth = await app.request("/guarded/42");
    expect(unauth.status).toBe(401);
    expect(await unauth.text()).toBe("Unauthorized");

    const notFound = await app.request("/guarded/99", {
      headers: { "x-api-key": "k-1" },
    });
    expect(notFound.status).toBe(404);
    expect(await notFound.text()).toBe("Item 99 not found");

    const ok = await app.request("/guarded/42", {
      headers: { "x-api-key": "k-1" },
    });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ token: "k-1", item: "found-42" });

    const teapot = await app.request("/teapot");
    expect(teapot.status).toBe(418);
    expect(await teapot.text()).toBe("Teapot");

    const compiled = await Bun.file(new URL("./dist/hono-api.js", import.meta.url)).text();
    expect(compiled).not.toContain("hono/http-exception");
  });

  test("Round 28: hono/validator Zero-Context fusion (query, param, header, cookie, async json) & import pruning", async () => {
    const badQ = await app.request("/v-query");
    expect(badQ.status).toBe(400);
    expect(await badQ.json()).toEqual({ error: "term required" });

    const okQ = await app.request("/v-query?term=%20pyris%20");
    expect(okQ.status).toBe(200);
    expect(await okQ.json()).toEqual({ term: "pyris" });

    const forbid = await app.request("/v-multi/7", { headers: { "x-role": "guest" } });
    expect(forbid.status).toBe(403);
    expect(await forbid.text()).toBe("forbidden");

    const okMulti = await app.request("/v-multi/7", {
      headers: { "x-role": "editor", cookie: "sid=s-99" },
    });
    expect(okMulti.status).toBe(200);
    expect(await okMulti.json()).toEqual({
      param: { id: 7 },
      header: { role: "editor" },
      cookie: { sid: "s-99" },
    });

    const badAsync = await app.request("/v-async", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: "nope" }),
    });
    expect(badAsync.status).toBe(422);

    const okAsync = await app.request("/v-async", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: "ok-123" }),
    });
    expect(okAsync.status).toBe(200);
    expect(await okAsync.json()).toEqual({ code: "ok-123" });

    const compiled = await Bun.file(new URL("./dist/hono-api.js", import.meta.url)).text();
    expect(compiled).not.toContain("hono/validator");
    expect(compiled).toContain('case "/v-query": { let __pyris_valid_query;');
  });
});
