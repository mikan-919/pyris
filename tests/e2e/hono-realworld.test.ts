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
