import { describe, expect, test } from "bun:test";
import { hc } from "hono/client";
import type { AppType } from "./hono-ecosystem";
// @ts-ignore — generated at build time by `pyris build`
import app from "./dist/hono-ecosystem.js";

describe("Pyris Ecosystem: hono/jsx, hono/streaming & hono/client", () => {
  test("hono/jsx SSR renders JSX components with auto-escaping", async () => {
    const res = await app.request("/jsx/hello/Pyris");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(await res.text()).toBe('<div class="greeting"><h1>Hello Pyris!</h1></div>');
  });

  test("hono/jsx SSR supports async JSX components", async () => {
    const res = await app.request("/jsx/async");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('<section data-async="true">Loaded via AOT</section>');
  });

  test("c.setRenderer() and c.render() wrap JSX content", async () => {
    const res = await app.request("/custom/page");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(await res.text()).toBe("<!doctype html><main><p>Custom Layout</p></main>");
  });

  test("official hono/jsx-renderer middleware works with c.render()", async () => {
    const res = await app.request("/ssr/home");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    const html = await res.text();
    expect(html).toContain("<html><body><h2>SSR Home</h2></body></html>");
  });

  test("hono/streaming streamText streams chunks", async () => {
    const res = await app.request("/stream/text");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/plain");
    expect(await res.text()).toBe("chunk-1\nchunk-2\n");
  });

  test("hono/streaming streamSSE streams Server-Sent Events", async () => {
    const res = await app.request("/stream/sse");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    const text = await res.text();
    expect(text).toContain("event: update");
    expect(text).toContain("data: pyris-event");
    expect(text).toContain("id: 42");
  });

  test("hono/client hc<AppType>() works end-to-end against compiled Pyris app", async () => {
    const client = hc<AppType>("http://localhost", {
      fetch: (input: RequestInfo | URL, init?: RequestInit) => app.fetch(new Request(input, init)),
    });

    const helloRes = await client.rpc.hello.$get();
    expect(helloRes.status).toBe(200);
    const helloData = await helloRes.json();
    expect(helloData).toEqual({ ok: true, framework: "pyris" });

    const sumRes = await client.rpc.sum.$post({
      // @ts-ignore — raw JSON body without validator schema
      json: { a: 19, b: 23 },
    });
    expect(sumRes.status).toBe(201);
    expect(await sumRes.json()).toEqual({ sum: 42 });
  });
});
