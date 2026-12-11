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

    const xssRes = await app.request("/jsx/hello/%3Cscript%3Ealert(%22x%22)%3C%2Fscript%3E");
    expect(xssRes.status).toBe(200);
    expect(await xssRes.text()).toBe(
      '<div class="greeting"><h1>Hello &lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;!</h1></div>',
    );
  });

  test("hono/jsx AOT handles Fragment, void tags, boolean/aria attrs, className, null/0 children, and dangerouslySetInnerHTML", async () => {
    const res = await app.request("/jsx/edge/a%26b");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe(
      '<div class="box" aria-hidden="true" data-flag="false">0<span>a&amp;b</span><br/><input type="text" disabled=""/></div><em><b>raw</b></em>',
    );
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
    expect(html).toBe("<!DOCTYPE html><html><head><title>Default</title></head><body><h2>SSR Home</h2></body></html>");

    const titled = await app.request("/ssr/titled/A%3CB");
    expect(titled.status).toBe(200);
    expect(await titled.text()).toBe(
      "<!DOCTYPE html><html><head><title>A&lt;B</title></head><body><p>Body</p></body></html>",
    );
  });

  test("hono/jsx AOT handles conditionals, static style folding, compound props, and .map() loops", async () => {
    const adminRes = await app.request("/jsx/panel/alice/admin");
    expect(adminRes.status).toBe(200);
    expect(await adminRes.text()).toBe(
      '<section style="background-color:#fff;padding:8px;margin-top:0px;z-index:3"><h2>ALICE</h2><span class="b">ADMIN</span><p>yes</p></section>',
    );

    const guestRes = await app.request("/jsx/panel/bob/guest");
    expect(guestRes.status).toBe(200);
    expect(await guestRes.text()).toBe(
      '<section style="background-color:#fff;padding:8px;margin-top:0px;z-index:3"><h2>BOB</h2><p>no</p></section>',
    );

    const listRes = await app.request("/jsx/list");
    expect(listRes.status).toBe(200);
    expect(await listRes.text()).toBe(
      '<ul><li data-idx="0" class="on">alpha</li><li data-idx="1" class="off">&lt;beta&gt;</li></ul>',
    );
  });

  test("hono/html tagged template + raw() + nested .map() compiles AOT with XSS escaping", async () => {
    const res = await app.request("/html/tpl/%3Cimg%20src%3Dx%3E");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(await res.text()).toBe(
      '<article><h1>&lt;img src=x&gt;</h1><p>&lt;img src=x&gt;</p><b>raw</b><ul><li>alpha</li><li>&lt;beta&gt;</li></ul></article>',
    );
  });

  test("cross-file JSX components (default + aliased named + internal helper) inline AOT and prune imports", async () => {
    const res = await app.request("/jsx/cross-file/Mikan%3C1%3E");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe(
      '<main data-title="Cross"><div class="content"><div class="user-card"><h3>Mikan&lt;1&gt;</h3><span class="pill">pro</span></div></div></main>',
    );
    const compiled = await Bun.file(new URL("./dist/hono-ecosystem.js", import.meta.url)).text();
    expect(compiled).not.toContain("./jsx-components");
  });

  test("transitive barrel re-export + multi-const + async cross-file JSX components inline AOT and prune imports", async () => {
    const cardRes = await app.request("/jsx/barrel/Pyris%3Cv0.4%3E");
    expect(cardRes.status).toBe(200);
    expect(await cardRes.text()).toBe(
      '<article class="barrel-card"><h4>[Pyris&lt;v0.4&gt;]</h4><span class="tag">AOT</span></article>',
    );

    const asyncRes = await app.request("/jsx/async-profile/mikan%3Cdev%3E");
    expect(asyncRes.status).toBe(200);
    expect(await asyncRes.text()).toBe(
      '<div class="async-profile">User: MIKAN&lt;DEV&gt;</div>',
    );

    const compiled = await Bun.file(new URL("./dist/hono-ecosystem.js", import.meta.url)).text();
    expect(compiled).not.toContain("./jsx-barrel");
    expect(compiled).not.toContain("hono/jsx/jsx-runtime");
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

  test("Round 17 JSX AOT: early if-return, spread props, and .filter().map() single-loop fusion", async () => {
    // Early return null
    const empty = await app.request("/jsx/r17/badge");
    expect(empty.status).toBe(200);
    expect(await empty.text()).toBe("");

    // Early return JSX
    const err = await app.request("/jsx/r17/badge?s=err");
    expect(await err.text()).toBe('<span class="err">ERR</span>');

    // Spread props + default value when label is undefined
    const def = await app.request("/jsx/r17/badge?s=live");
    expect(await def.text()).toBe('<span class="ok">LIVE:ok</span>');

    // Spread props with explicit value
    const custom = await app.request("/jsx/r17/badge?s=live&l=v2");
    expect(await custom.text()).toBe('<span class="ok">LIVE:v2</span>');

    // Static override after spread
    const pinned = await app.request("/jsx/r17/badge-pinned?s=go");
    expect(await pinned.text()).toBe('<span class="ok">GO:pinned</span>');

    // .filter().map() single-loop fusion with XSS escaping
    const list = await app.request("/jsx/r17/filter-map");
    expect(await list.text()).toBe("<ul><li>alpha</li><li>gamma&lt;1&gt;</li></ul>");

    const compiled = await Bun.file(new URL("./dist/hono-ecosystem.js", import.meta.url)).text();
    expect(compiled).not.toContain("filterItems.filter(");
    expect(compiled).not.toContain("const GuardBadge =");
  });
});
