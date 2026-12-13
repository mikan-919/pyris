import { describe, expect, test } from "bun:test";
// @ts-ignore — generated at build time by `pyris build`
import app, { websocket } from "./dist/hono-realworld.js";

describe("Pyris Real-World Ecosystem: @hono/zod-validator, serveStatic & WebSocket", () => {
  test("@hono/zod-validator validates JSON body and returns 400 on invalid input", async () => {
    const ok = await app.request("/zod/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Alice", age: 30 }),
    });
    expect(ok.status).toBe(201);
    expect(await ok.json()).toEqual({
      created: true,
      user: { name: "Alice", age: 30 },
    });

    const bad = await app.request("/zod/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "A", age: -5 }),
    });
    expect(bad.status).toBe(400);

    const malformed = await app.request("/zod/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{not-json",
    });
    expect(malformed.status).toBe(400);
    expect(await malformed.text()).toBe("Malformed JSON in request body");

    // Round 16: @hono/zod-validator fused AOT & import pruned
    const compiled = await Bun.file(new URL("./dist/hono-realworld.js", import.meta.url)).text();
    expect(compiled).not.toContain("@hono/zod-validator");
    expect(compiled).toContain("safeParseAsync");
  });

  test("@hono/zod-validator validates query parameters", async () => {
    const ok = await app.request("/zod/search?q=pyris");
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ query: "pyris" });

    const bad = await app.request("/zod/search");
    expect(bad.status).toBe(400);
  });

  test("Round 21: @hono/zod-validator header & cookie targets + hono/csrf AOT fusion", async () => {
    const hOk = await app.request("/zod/header", {
      headers: { "X-Client": "web-v1" },
    });
    expect(hOk.status).toBe(200);
    expect(await hOk.json()).toEqual({ client: "web-v1" });

    const hBad = await app.request("/zod/header");
    expect(hBad.status).toBe(400);

    const cOk = await app.request("/zod/cookie", {
      headers: { Cookie: "token=abc%20123; other=x" },
    });
    expect(cOk.status).toBe(200);
    expect(await cOk.json()).toEqual({ token: "abc 123" });

    const cBad = await app.request("/zod/cookie", {
      headers: { Cookie: "token=ab" },
    });
    expect(cBad.status).toBe(400);

    // hono/csrf: GET is safe, cross-site form POST is 403, trusted Origin / same-origin / JSON POST pass
    const getRes = await app.request("/csrf/ping");
    expect(getRes.status).toBe(200);
    expect(await getRes.text()).toBe("pong");

    const blocked = await app.request("/csrf/submit", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: "https://evil.example",
        "Sec-Fetch-Site": "cross-site",
      },
      body: "a=1",
    });
    expect(blocked.status).toBe(403);
    expect(await blocked.text()).toBe("Forbidden");

    const trustedOrigin = await app.request("/csrf/submit", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: "https://trusted.example",
      },
      body: "a=1",
    });
    expect(trustedOrigin.status).toBe(200);
    expect(await trustedOrigin.json()).toEqual({ accepted: true });

    const sameOrigin = await app.request("/csrf/submit", {
      method: "POST",
      headers: {
        "Content-Type": "text/plain",
        "Sec-Fetch-Site": "same-origin",
      },
      body: "hi",
    });
    expect(sameOrigin.status).toBe(200);

    const jsonPost = await app.request("/csrf/submit", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://evil.example",
      },
      body: "{}",
    });
    expect(jsonPost.status).toBe(200);

    const compiled = await Bun.file(new URL("./dist/hono-realworld.js", import.meta.url)).text();
    expect(compiled).toContain('return new Response("Forbidden", __HDR_');
    expect(compiled).not.toContain("@hono/zod-validator");
  });

  test("@hono/bun serveStatic serves static files", async () => {
    const res = await app.request("/assets/hello.txt");
    expect(res.status).toBe(200);
    expect((await res.text()).trim()).toBe("hello from pyris static asset");
  });

  test("@hono/bun createBunWebSocket + upgradeWebSocket echoes messages over live Bun.serve()", async () => {
    const server = Bun.serve({
      port: 0,
      fetch: app.fetch,
      websocket,
    });
    try {
      const received = await new Promise<string>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${server.port}/ws`);
        const timer = setTimeout(() => reject(new Error("WebSocket timeout")), 3000);
        ws.onopen = () => ws.send("ping-pyris");
        ws.onmessage = (e) => {
          clearTimeout(timer);
          ws.close();
          resolve(String(e.data));
        };
        ws.onerror = (err) => {
          clearTimeout(timer);
          reject(err);
        };
      });
      expect(received).toBe("echo:ping-pyris");
    } finally {
      server.stop(true);
    }
  });
});
