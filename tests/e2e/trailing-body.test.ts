import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import honoApp from "./trailing-body";
import pyrisApp from "./dist/trailing-body.js";

async function assertParity(input: string, init?: RequestInit) {
  const mkReq = () => new Request(`http://localhost${input}`, init);
  const hRes = await honoApp.fetch(mkReq());
  const pRes = await pyrisApp.fetch(mkReq());
  expect(pRes.status).toBe(hRes.status);
  expect(pRes.headers.get("location")).toBe(hRes.headers.get("location"));
  const hBody = await hRes.text();
  const pBody = await pRes.text();
  expect(pBody).toBe(hBody);
  return { status: pRes.status, location: pRes.headers.get("location"), body: pBody };
}

function makeStream(chunks: string[]): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(enc.encode(chunk));
      }
      controller.close();
    },
  });
}

describe("Feature #4: hono/trailing-slash & hono/body-limit Zero-Context AOT Fusion (Pyris === Hono v5)", () => {
  test("compiles Zero-Context and prunes official middleware imports", () => {
    const compiled = readFileSync(new URL("./dist/trailing-body.js", import.meta.url), "utf8");
    expect(compiled).not.toContain("class __PyrisContext");
    expect(compiled).not.toContain("hono/trailing-slash");
    expect(compiled).not.toContain("hono/body-limit");
    expect(compiled).toContain("__pyris_body_limit(");
  });

  test("trimTrailingSlash() matches Hono v5 on root, matched route, 404 trailing slash, query, HEAD, and POST", async () => {
    expect((await assertParity("/")).status).toBe(200);
    expect((await assertParity("/items")).status).toBe(200);

    const r1 = await assertParity("/items/");
    expect(r1.status).toBe(301);
    expect(r1.location).toBe("http://localhost/items");

    const r2 = await assertParity("/items/?a=1&b=2");
    expect(r2.status).toBe(301);
    expect(r2.location).toBe("http://localhost/items?a=1&b=2");

    const rHead = await assertParity("/items/", { method: "HEAD" });
    expect(rHead.status).toBe(301);
    expect(rHead.location).toBe("http://localhost/items");

    const rPost = await assertParity("/items/", { method: "POST" });
    expect(rPost.status).toBe(404);
  });

  test("appendTrailingSlash({ alwaysRedirect: true }) matches Hono v5", async () => {
    const r1 = await assertParity("/docs/guide");
    expect(r1.status).toBe(301);
    expect(r1.location).toBe("http://localhost/docs/guide/");

    const r2 = await assertParity("/docs/guide?v=2");
    expect(r2.status).toBe(301);
    expect(r2.location).toBe("http://localhost/docs/guide/?v=2");

    const r3 = await assertParity("/docs/guide/");
    expect(r3.status).toBe(200);
    expect(r3.body).toBe("guide");

    const rPost = await assertParity("/docs/guide", { method: "POST" });
    expect(rPost.status).toBe(404);
  });

  test("bodyLimit({ maxSize: 32 }) matches Hono v5 for GET, Content-Length, streaming ReadableStream, and 404", async () => {
    const rGet = await assertParity("/upload/info");
    expect(rGet.status).toBe(200);

    const rUnder = await assertParity("/upload/echo", {
      method: "POST",
      headers: { "content-type": "text/plain", "content-length": "11" },
      body: "hello world",
    });
    expect(rUnder.status).toBe(200);
    expect(JSON.parse(rUnder.body)).toEqual({ len: 11, txt: "hello world" });

    const overPayload = "x".repeat(40);
    const rOver = await assertParity("/upload/echo", {
      method: "POST",
      headers: { "content-type": "text/plain", "content-length": String(overPayload.length) },
      body: overPayload,
    });
    expect(rOver.status).toBe(413);
    expect(rOver.body).toBe("Payload Too Large");

    // Streaming ReadableStream without Content-Length (under limit)
    const hStreamOk = await honoApp.fetch(
      new Request("http://localhost/upload/echo", {
        method: "POST",
        body: makeStream(["hello ", "stream"]),
      }),
    );
    const pStreamOk = await pyrisApp.fetch(
      new Request("http://localhost/upload/echo", {
        method: "POST",
        body: makeStream(["hello ", "stream"]),
      }),
    );
    expect(pStreamOk.status).toBe(hStreamOk.status);
    expect(pStreamOk.status).toBe(200);
    expect(await pStreamOk.text()).toBe(await hStreamOk.text());

    // Streaming ReadableStream without Content-Length (over limit)
    const hStreamOver = await honoApp.fetch(
      new Request("http://localhost/upload/echo", {
        method: "POST",
        body: makeStream(["a".repeat(20), "b".repeat(20)]),
      }),
    );
    const pStreamOver = await pyrisApp.fetch(
      new Request("http://localhost/upload/echo", {
        method: "POST",
        body: makeStream(["a".repeat(20), "b".repeat(20)]),
      }),
    );
    expect(pStreamOver.status).toBe(hStreamOver.status);
    expect(pStreamOver.status).toBe(413);
    expect(await pStreamOver.text()).toBe(await hStreamOver.text());

    // Unmatched route under /upload/* with oversized body must still 413
    const r404Over = await assertParity("/upload/missing", {
      method: "POST",
      headers: { "content-length": "64" },
      body: "z".repeat(64),
    });
    expect(r404Over.status).toBe(413);
  });
});
