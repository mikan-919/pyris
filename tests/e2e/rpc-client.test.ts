import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import pyrisApp from "./dist/fixture.js";
import { createClient } from "./dist/fixture.client.ts";

describe("Feature #3: pyris client — AOT Lightweight Typed RPC Client", () => {
  test("generated client has zero external imports and concrete O(1) TypeScript types", () => {
    const src = readFileSync(new URL("./dist/fixture.client.ts", import.meta.url), "utf8");
    expect(src).not.toContain('from "hono');
    expect(src).toContain("export interface PyrisClient");
    expect(src).toContain("export function createClient(");
    expect(src).toContain("Promise<PyrisResponse<{ list: string[] }>>");
    expect(src).toContain("Promise<PyrisResponse<{ subId: string }>>");
  });

  test("executes static, query, JSON POST, regex param, optional param, basePath+route, and $url end-to-end", async () => {
    const client = createClient("http://localhost", {
      fetch: ((input: RequestInfo | URL, init?: RequestInit) =>
        pyrisApp.fetch(new Request(input, init))) as typeof fetch,
      headers: { "x-admin": "secret" },
    });

    const rootRes = await client.$get();
    expect(rootRes.status).toBe(200);
    expect(await rootRes.text()).toBe("Hello Pyris!");

    const echoRes = await client.echo.$post({ json: { name: "pyris-rpc" } });
    expect(echoRes.status).toBe(201);
    expect(await echoRes.json()).toEqual({ received: "pyris-rpc", trace: "t-123" });

    const searchRes = await client.search.$get({ query: { q: "aot", tag: "rust" } });
    expect(searchRes.status).toBe(200);
    expect(await searchRes.json()).toEqual({ q: "aot", tag: "rust" });

    const postRes = await client.posts[":id"].$get({ param: { id: "42" } });
    expect(postRes.status).toBe(200);
    expect(await postRes.json()).toEqual({ postId: 42 });

    const optNone = await client.animals[":type?"].$get();
    expect(await optNone.json()).toEqual({ type: "all" });

    const optSome = await client.animals[":type?"].$get({ param: { type: "cats" } });
    expect(await optSome.json()).toEqual({ type: "cats" });

    // basePath("/api") + route("/items", sub)
    const itemsRes = await client.api.items.$get();
    expect(await itemsRes.json()).toEqual({ list: ["a", "b"] });

    const itemRes = await client.api.items[":id"].$get({ param: { id: "item-7" } });
    expect(await itemRes.json()).toEqual({ subId: "item-7" });

    // Default client headers passed through
    const adminRes = await client.admin.dashboard.$get();
    expect(adminRes.status).toBe(200);
    expect(await adminRes.text()).toBe("secret-dashboard");

    // $url helper
    const builtUrl = client.posts[":id"].$url({ param: { id: "99" }, query: { sort: "asc" } });
    expect(builtUrl.toString()).toBe("http://localhost/posts/99?sort=asc");
  });
});
