import { beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import honoZeroApp, {
  capturedLogs as honoLogs,
  ES256_PUBLIC_JWK,
} from "./dogfood-round5-zero";
// @ts-ignore — generated at build time by `pyris build --fail-on-fallback`
import pyrisZeroApp, { capturedLogs as pyrisLogs } from "./dist/dogfood-round5-zero.js";

import honoFullApp, {
  dynamicJwkStore as honoDynJwks,
  staticTrace as honoStaticTrace,
} from "./dogfood-round5";
// @ts-ignore — generated at build time by `pyris build`
import pyrisFullApp, {
  dynamicJwkStore as pyrisDynJwks,
  staticTrace as pyrisStaticTrace,
} from "./dist/dogfood-round5.js";

const ES256_PRIVATE_JWK: JsonWebKey = {
  crv: "P-256",
  d: "ys_9KYCGbjWWifyWcyrkKcM0Qs5pStg0Y6Ugan6w7Cs",
  ext: true,
  key_ops: ["sign"],
  kty: "EC",
  x: "qWlHInVb_VMijo_ajnZT0dDoFSFOWyyqmz2L4y7ZRgc",
  y: "yk8PGjEpw0Tzlx9WDhHOlReQy95mqvHZ3q1ZfF8oPfc",
};

function b64uEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uJson(obj: unknown): string {
  return b64uEncode(new TextEncoder().encode(JSON.stringify(obj)));
}

async function signJwtWithWebCrypto(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  signAlgo: AlgorithmIdentifier | EcdsaParams,
): Promise<string> {
  const signingInput = `${b64uJson(header)}.${b64uJson(payload)}`;
  const sig = await crypto.subtle.sign(
    signAlgo,
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${b64uEncode(new Uint8Array(sig))}`;
}

async function gunzipBytes(bytes: Uint8Array): Promise<string> {
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  return await new Response(stream).text();
}

let es256PrivKey!: CryptoKey;
let rs256PrivKey!: CryptoKey;

beforeAll(async () => {
  es256PrivKey = await crypto.subtle.importKey(
    "jwk",
    ES256_PRIVATE_JWK,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );

  const rsaPair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  rs256PrivKey = rsaPair.privateKey;
  const rsaPubJwk = {
    ...(await crypto.subtle.exportKey("jwk", rsaPair.publicKey)),
    kid: "pyris-rs256-dyn",
    alg: "RS256",
  };
  honoDynJwks.splice(0, honoDynJwks.length, rsaPubJwk, ES256_PUBLIC_JWK);
  pyrisDynJwks.splice(0, pyrisDynJwks.length, rsaPubJwk, ES256_PUBLIC_JWK);
});

describe("Dogfooding Round 5 — Track 1 & 2: --explain Parity & Post-Response Middleware Combinations", () => {
  test("zero-context bundle contains zero Node/Bun globals and passes CLI --explain --fail-on-fallback with context_eliminated on pure same-path fallthrough", async () => {
    const zeroBundle = await Bun.file(
      new URL("./dist/dogfood-round5-zero.js", import.meta.url),
    ).text();
    expect(zeroBundle).not.toContain("process.");
    expect(zeroBundle).not.toContain("Buffer.");
    expect(zeroBundle).not.toContain("require(");
    expect(zeroBundle).not.toContain('from "hono/jsx');
    expect(zeroBundle).not.toContain('from "hono/html"');
    expect(zeroBundle).not.toContain('from "hono/jwk"');
    expect(zeroBundle).not.toContain('from "hono/cookie"');

    // Run CLI `--explain --fail-on-fallback --json` on a pure same-path fallthrough + post-mw combo app
    const tmpDir = mkdtempSync(join(tmpdir(), "pyris-explain-r5-"));
    const pyrisBin = resolve(import.meta.dir, "../../target/debug/pyris");
    try {
      const appFile = join(tmpDir, "ab.ts");
      writeFileSync(
        appFile,
        `import { Hono } from "hono";
import { prettyJSON } from "hono/pretty-json";
import { etag } from "hono/etag";

const app = new Hono<{ Variables: { ab: string } }>();
app.use("*", prettyJSON());
app.use("*", etag());
app.get("/api/ab", async (c, next) => {
  c.set("ab", c.req.query("v") ?? "B");
  c.header("x-ab", "1");
  await next();
});
app.get("/api/ab", (c) => c.json({ ab: c.get("ab") }));
export default app;
`,
      );
      const explainRun = Bun.spawnSync(
        [pyrisBin, "build", appFile, "-o", join(tmpDir, "ab.js"), "--explain", "--fail-on-fallback"],
        { cwd: tmpDir, stdout: "pipe", stderr: "pipe" },
      );
      expect(explainRun.exitCode).toBe(0);
      const explainOut =
        new TextDecoder().decode(explainRun.stdout) +
        new TextDecoder().decode(explainRun.stderr);
      expect(explainOut).not.toContain("[FALLBACK]");
      expect(explainOut).toContain("[ZERO-CTX]");
      expect(explainOut).toContain("eliminated");

      const jsonRun = Bun.spawnSync(
        [pyrisBin, "build", appFile, "--explain", "--fail-on-fallback", "--json"],
        { cwd: tmpDir, stdout: "pipe", stderr: "pipe" },
      );
      expect(jsonRun.exitCode).toBe(0);
      const parsed = JSON.parse(new TextDecoder().decode(jsonRun.stdout));
      expect(parsed.report.contextFallbackRoutes).toBe(0);
      expect(parsed.report.zeroContextRoutes).toBe(2);
      expect(parsed.report.contextEliminated).toBe(true);
      expect(parsed.code).not.toContain("class __PyrisContext");
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("fuses timing + prettyJSON (both orders) with 100% Hono v5 parity and __queryStart safety", async () => {
    for (const url of [
      "http://localhost/mw/tp/data?filter=books",
      "http://localhost/mw/tp/data?pretty&filter=books",
      "http://localhost/mw/pt/data",
      "http://localhost/mw/pt/data?pretty",
    ]) {
      const [hRes, pRes] = await Promise.all([
        honoZeroApp.fetch(new Request(url)),
        pyrisZeroApp.fetch(new Request(url)),
      ]);
      expect(pRes.status).toBe(hRes.status);
      expect(pRes.headers.get("content-type")?.startsWith("application/json")).toBe(true);
      expect(hRes.headers.get("content-type")?.startsWith("application/json")).toBe(true);
      expect(pRes.headers.get("server-timing")).toMatch(/total;dur=/);
      expect(hRes.headers.get("server-timing")).toMatch(/total;dur=/);
      expect(await pRes.text()).toBe(await hRes.text());
    }
  });

  test("preserves exact Hono v5 onion post-phase order for logger+etag, etag+logger, timing+etag, etag+timing, and 3-way logger+timing+etag", async () => {
    // 1. logger(outer) -> etag(inner): on If-None-Match hit, inner etag sets 304 BEFORE outer logger logs status!
    honoLogs.length = 0;
    pyrisLogs.length = 0;
    const leUrl = "http://localhost/mw/le/doc";
    const [hLe1, pLe1] = await Promise.all([
      honoZeroApp.fetch(new Request(leUrl)),
      pyrisZeroApp.fetch(new Request(leUrl)),
    ]);
    expect(await pLe1.text()).toBe(await hLe1.text());
    const leTag = hLe1.headers.get("etag")!;
    expect(pLe1.headers.get("etag")).toBe(leTag);

    const [hLe304, pLe304] = await Promise.all([
      honoZeroApp.fetch(new Request(leUrl, { headers: { "If-None-Match": leTag } })),
      pyrisZeroApp.fetch(new Request(leUrl, { headers: { "If-None-Match": leTag } })),
    ]);
    expect(pLe304.status).toBe(304);
    expect(hLe304.status).toBe(304);
    expect(pyrisLogs).toEqual(honoLogs);
    expect(pyrisLogs.some((l) => l.includes("304"))).toBe(true);

    // 2. etag(outer) -> logger(inner): inner logger logs 200 BEFORE outer etag turns response into 304!
    honoLogs.length = 0;
    pyrisLogs.length = 0;
    const elUrl = "http://localhost/mw/el/doc";
    const [hEl1, pEl1] = await Promise.all([
      honoZeroApp.fetch(new Request(elUrl)),
      pyrisZeroApp.fetch(new Request(elUrl)),
    ]);
    const elTag = hEl1.headers.get("etag")!;
    expect(pEl1.headers.get("etag")).toBe(elTag);

    honoLogs.length = 0;
    pyrisLogs.length = 0;
    const [hEl304, pEl304] = await Promise.all([
      honoZeroApp.fetch(new Request(elUrl, { headers: { "If-None-Match": elTag } })),
      pyrisZeroApp.fetch(new Request(elUrl, { headers: { "If-None-Match": elTag } })),
    ]);
    expect(pEl304.status).toBe(304);
    expect(hEl304.status).toBe(304);
    expect(pyrisLogs).toEqual(honoLogs);

    // 3. timing + etag (with Set-Cookie) and etag + timing on 200, 304, and HEAD
    for (const baseUrl of [
      "http://localhost/mw/te/resource",
      "http://localhost/mw/et/resource",
    ]) {
      const [h200, p200] = await Promise.all([
        honoZeroApp.fetch(new Request(baseUrl)),
        pyrisZeroApp.fetch(new Request(baseUrl)),
      ]);
      expect(p200.status).toBe(200);
      expect(p200.headers.get("etag")).toBe(h200.headers.get("etag"));
      expect(p200.headers.getSetCookie()).toEqual(h200.headers.getSetCookie());
      expect(Boolean(p200.headers.get("server-timing"))).toBe(
        Boolean(h200.headers.get("server-timing")),
      );

      const tag = h200.headers.get("etag")!;
      const [h304, p304] = await Promise.all([
        honoZeroApp.fetch(new Request(baseUrl, { headers: { "If-None-Match": tag } })),
        pyrisZeroApp.fetch(new Request(baseUrl, { headers: { "If-None-Match": tag } })),
      ]);
      expect(p304.status).toBe(304);
      expect(h304.status).toBe(304);
      expect(p304.headers.get("etag")).toBe(h304.headers.get("etag"));
      expect(Boolean(p304.headers.get("server-timing"))).toBe(
        Boolean(h304.headers.get("server-timing")),
      );

      const [hHead, pHead] = await Promise.all([
        honoZeroApp.fetch(new Request(baseUrl, { method: "HEAD" })),
        pyrisZeroApp.fetch(new Request(baseUrl, { method: "HEAD" })),
      ]);
      expect(pHead.status).toBe(hHead.status);
      expect(await pHead.text()).toBe("");
    }

    // 4. 3-way logger + timing + etag
    honoLogs.length = 0;
    pyrisLogs.length = 0;
    const [hTriple, pTriple] = await Promise.all([
      honoZeroApp.fetch(new Request("http://localhost/mw/lte/triple?tag=ok")),
      pyrisZeroApp.fetch(new Request("http://localhost/mw/lte/triple?tag=ok")),
    ]);
    expect(pTriple.headers.get("etag")).toBe(hTriple.headers.get("etag"));
    expect(pTriple.headers.get("server-timing")).toMatch(/total;dur=/);
    expect(await pTriple.json()).toEqual(await hTriple.json());
    expect(pyrisLogs).toEqual(honoLogs);
  });

  test("fuses prettyJSON + etag and compress + etag (both orders) identically to Hono v5", async () => {
    for (const path of ["/mw/pe/json", "/mw/ep/json"]) {
      for (const qs of ["", "?pretty"]) {
        const url = `http://localhost${path}${qs}`;
        const [hRes, pRes] = await Promise.all([
          honoZeroApp.fetch(new Request(url)),
          pyrisZeroApp.fetch(new Request(url)),
        ]);
        expect(pRes.status).toBe(hRes.status);
        expect(pRes.headers.get("etag")).toBe(hRes.headers.get("etag"));
        expect(await pRes.text()).toBe(await hRes.text());
      }
    }

    for (const path of ["/mw/ce/blob", "/mw/ec/blob"]) {
      const url = `http://localhost${path}`;
      const [hRes, pRes] = await Promise.all([
        honoZeroApp.fetch(new Request(url, { headers: { "Accept-Encoding": "gzip" } })),
        pyrisZeroApp.fetch(new Request(url, { headers: { "Accept-Encoding": "gzip" } })),
      ]);
      expect(pRes.status).toBe(hRes.status);
      expect(pRes.headers.get("content-encoding")).toBe("gzip");
      expect(hRes.headers.get("content-encoding")).toBe("gzip");
      expect(pRes.headers.get("etag")).toBe(hRes.headers.get("etag"));
      const [hText, pText] = await Promise.all([
        gunzipBytes(new Uint8Array(await hRes.arrayBuffer())),
        gunzipBytes(new Uint8Array(await pRes.arrayBuffer())),
      ]);
      expect(pText).toBe(hText);
    }
  });

  test("fuses static & dynamic same-path next() fallthrough routes identically to Hono v5", async () => {
    for (const url of [
      "http://localhost/fallthrough/ab",
      "http://localhost/fallthrough/ab?force=A",
      "http://localhost/fallthrough/chain",
      "http://localhost/fallthrough/items/sku-900?mode=pro",
    ]) {
      const [hRes, pRes] = await Promise.all([
        honoZeroApp.fetch(new Request(url)),
        pyrisZeroApp.fetch(new Request(url)),
      ]);
      expect(pRes.status).toBe(hRes.status);
      expect(pRes.headers.get("x-ab-pre")).toBe(hRes.headers.get("x-ab-pre"));
      expect(pRes.headers.get("x-step-1")).toBe(hRes.headers.get("x-step-1"));
      expect(pRes.headers.get("x-item-mw")).toBe(hRes.headers.get("x-item-mw"));
      expect(await pRes.json()).toEqual(await hRes.json());
    }
  });
});

describe("Dogfooding Round 5 — Track 3b: JSX Deep Async Nesting, Context, Suspense & Streaming", () => {
  test("compiles 4-level nested async JSX + raw() + untrusted object XSS escaping identically to Hono v5", async () => {
    const url = "http://localhost/jsx/deep/alpha-7";
    const [hRes, pRes] = await Promise.all([
      honoZeroApp.fetch(new Request(url)),
      pyrisZeroApp.fetch(new Request(url)),
    ]);
    expect(pRes.status).toBe(200);
    const [hHtml, pHtml] = await Promise.all([hRes.text(), pRes.text()]);
    expect(pHtml).toBe(hHtml);
    expect(pHtml).toContain('<span class="obj"></span>');
    expect(pHtml).toContain("<!--trusted:ALPHA-7-->");
    expect(pHtml).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
    expect(pHtml).not.toContain('<script>alert("xss")</script>');
  });

  test("preserves hono/jsx createContext & useContext across nested Providers and async await boundaries", async () => {
    for (const url of [
      "http://localhost/jsx-ctx/default",
      "http://localhost/jsx-ctx/nested/ja-JP",
    ]) {
      const [hRes, pRes] = await Promise.all([
        honoFullApp.fetch(new Request(url)),
        pyrisFullApp.fetch(new Request(url)),
      ]);
      expect(pRes.status).toBe(200);
      const [hHtml, pHtml] = await Promise.all([hRes.text(), pRes.text()]);
      expect(pHtml).toBe(hHtml);
    }
  });

  test("resolves nested <Suspense> in both c.html() Stringify mode and renderToReadableStream() chunked streaming mode", async () => {
    // 1. Non-streaming c.html(<Suspense>...) resolves callbacks in Stringify phase
    const [hHtmlRes, pHtmlRes] = await Promise.all([
      honoFullApp.fetch(new Request("http://localhost/jsx-suspense/html")),
      pyrisFullApp.fetch(new Request("http://localhost/jsx-suspense/html")),
    ]);
    expect(pHtmlRes.status).toBe(200);
    expect(pHtmlRes.headers.get("x-rendered-by")).toBe("suspense-html");
    expect(pHtmlRes.headers.get("content-type")).toBe(hHtmlRes.headers.get("content-type"));
    const [hResolved, pResolved] = await Promise.all([hHtmlRes.text(), pHtmlRes.text()]);
    expect(pResolved).toBe(hResolved);
    expect(pResolved).toContain("OuterReady");
    expect(pResolved).toContain("InnerReady");
    expect(pResolved).not.toContain("Loading outer...");
    expect(pResolved).not.toContain("Loading inner...");

    // 2. Streaming renderToReadableStream() via c.body(stream, { headers }) emits progressive template chunks + replacement scripts
    const readChunks = async (res: Response): Promise<string[]> => {
      const reader = res.body!.getReader();
      const dec = new TextDecoder();
      const chunks: string[] = [];
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(dec.decode(value, { stream: true }));
      }
      return chunks;
    };

    const [hStreamRes, pStreamRes] = await Promise.all([
      honoFullApp.fetch(new Request("http://localhost/jsx-suspense/stream")),
      pyrisFullApp.fetch(new Request("http://localhost/jsx-suspense/stream")),
    ]);
    expect(pStreamRes.status).toBe(200);
    expect(pStreamRes.headers.get("content-type")).toBe("text/html; charset=UTF-8");
    expect(pStreamRes.headers.get("x-stream-mode")).toBe("chunked");

    const [hChunks, pChunks] = await Promise.all([
      readChunks(hStreamRes),
      readChunks(pStreamRes),
    ]);
    expect(pChunks.length).toBeGreaterThanOrEqual(2);
    expect(hChunks.length).toBeGreaterThanOrEqual(2);
    // Initial shell chunk carries fallback placeholder, later chunks stream resolved template & replacement script
    expect(pChunks[0]).toContain("Loading outer...");
    const pFullStream = pChunks.join("");
    expect(pFullStream).toContain("StreamOuter");
    expect(pFullStream).toContain("StreamInner");
    expect(pFullStream).toContain("data-hono-target=");
    expect(pFullStream).toContain('data-theme="dark"');
  });
});

describe("Dogfooding Round 5 — Track 3d: hono/jwk, hono/csrf (fn origin), hono/cors (fn origin) & hono/serve-static", () => {
  test("verifies hono/jwk static Zero-Context & dynamic keys callback (ES256/RS256, cookie, allow_anon, 401 WWW-Authenticate) vs Hono v5", async () => {
    const now = Math.floor(Date.now() / 1000);
    const validEsToken = await signJwtWithWebCrypto(
      { alg: "ES256", typ: "JWT", kid: "pyris-es256-1" },
      {
        sub: "user-es",
        role: "admin",
        algTag: "es256",
        iss: "https://auth.pyris.dev",
        aud: "pyris-api",
        exp: now + 300,
      },
      es256PrivKey,
      { name: "ECDSA", hash: "SHA-256" },
    );
    const expiredEsToken = await signJwtWithWebCrypto(
      { alg: "ES256", typ: "JWT", kid: "pyris-es256-1" },
      {
        sub: "user-es",
        iss: "https://auth.pyris.dev",
        aud: "pyris-api",
        exp: now - 10,
      },
      es256PrivKey,
      { name: "ECDSA", hash: "SHA-256" },
    );
    const wrongKidToken = await signJwtWithWebCrypto(
      { alg: "ES256", typ: "JWT", kid: "unknown-kid" },
      { sub: "user-es", iss: "https://auth.pyris.dev", aud: "pyris-api", exp: now + 300 },
      es256PrivKey,
      { name: "ECDSA", hash: "SHA-256" },
    );

    // Zero-Context JWK checks: Bearer valid, Cookie valid, missing 401, malformed 401, expired 401, wrong kid 401, allow_anon guest/authed
    const zeroRequests = [
      new Request("http://localhost/jwk-zero/strict/me", {
        headers: { Authorization: `Bearer ${validEsToken}` },
      }),
      new Request("http://localhost/jwk-zero/strict/me", {
        headers: { Cookie: `id_token=${validEsToken}` },
      }),
      new Request("http://localhost/jwk-zero/strict/me"),
      new Request("http://localhost/jwk-zero/strict/me", {
        headers: { Authorization: "Basic abc" },
      }),
      new Request("http://localhost/jwk-zero/strict/me", {
        headers: { Authorization: `Bearer ${expiredEsToken}` },
      }),
      new Request("http://localhost/jwk-zero/strict/me", {
        headers: { Authorization: `Bearer ${wrongKidToken}` },
      }),
      new Request("http://localhost/jwk-zero/anon/feed"),
      new Request("http://localhost/jwk-zero/anon/feed", {
        headers: { Authorization: `Bearer ${validEsToken}` },
      }),
    ];

    for (const req of zeroRequests) {
      const [hRes, pRes] = await Promise.all([
        honoZeroApp.fetch(req.clone()),
        pyrisZeroApp.fetch(req.clone()),
      ]);
      expect(pRes.status).toBe(hRes.status);
      expect(pRes.statusText).toBe(hRes.statusText);
      expect(pRes.headers.get("www-authenticate")).toBe(hRes.headers.get("www-authenticate"));
      expect(await pRes.text()).toBe(await hRes.text());
    }

    // Dynamic `keys: async (c) => ...` with RS256 + ES256 + empty tenant rejection
    const validRsToken = await signJwtWithWebCrypto(
      { alg: "RS256", typ: "JWT", kid: "pyris-rs256-dyn" },
      { sub: "user-rs", algTag: "rs256", exp: now + 300 },
      rs256PrivKey,
      { name: "RSASSA-PKCS1-v1_5" },
    );

    for (const req of [
      new Request("http://localhost/jwk-dyn/claims", {
        headers: { Authorization: `Bearer ${validRsToken}` },
      }),
      new Request("http://localhost/jwk-dyn/claims", {
        headers: { Authorization: `Bearer ${validEsToken}` },
      }),
      new Request("http://localhost/jwk-dyn/claims", {
        headers: { Authorization: `Bearer ${validRsToken}`, "x-tenant": "empty" },
      }),
    ]) {
      const [hRes, pRes] = await Promise.all([
        honoFullApp.fetch(req.clone()),
        pyrisFullApp.fetch(req.clone()),
      ]);
      expect(pRes.status).toBe(hRes.status);
      expect(pRes.headers.get("www-authenticate")).toBe(hRes.headers.get("www-authenticate"));
      expect(await pRes.text()).toBe(await hRes.text());
    }
  });

  test("enforces hono/csrf with async function origin & secFetchSite callback identically to Hono v5", async () => {
    const cases: Request[] = [
      // Safe GET allowed without origin
      new Request("http://localhost/csrf-fn/action"),
      // Matching tenant origin on form-urlencoded -> 200
      new Request("http://localhost/csrf-fn/action", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "https://billing.trusted.example",
          "x-csrf-tenant": "billing",
        },
        body: "a=1",
      }),
      // Mismatched tenant origin on text/ping -> 403 Forbidden
      new Request("http://localhost/csrf-fn/action", {
        method: "POST",
        headers: {
          "Content-Type": "text/ping",
          Origin: "https://evil.example",
          "x-csrf-tenant": "billing",
        },
        body: "PING",
      }),
      // Allowed via secFetchSite callback when x-allow-sfs=1 -> 200
      new Request("http://localhost/csrf-fn/action", {
        method: "POST",
        headers: {
          "Content-Type": "text/plain",
          "Sec-Fetch-Site": "same-origin",
          "x-allow-sfs": "1",
        },
        body: "hello",
      }),
      // Blocked when secFetchSite=same-origin but x-allow-sfs missing and no Origin -> 403
      new Request("http://localhost/csrf-fn/action", {
        method: "POST",
        headers: {
          "Content-Type": "text/plain",
          "Sec-Fetch-Site": "same-origin",
        },
        body: "hello",
      }),
      // application/json bypasses browser form CSRF check in Hono v5 -> 200
      new Request("http://localhost/csrf-fn/action", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://untrusted.example",
        },
        body: JSON.stringify({ ok: true }),
      }),
    ];

    for (const req of cases) {
      const [hRes, pRes] = await Promise.all([
        honoFullApp.fetch(req.clone()),
        pyrisFullApp.fetch(req.clone()),
      ]);
      expect(pRes.status).toBe(hRes.status);
      expect(await pRes.text()).toBe(await hRes.text());
    }
  });

  test("handles hono/cors dynamic function origin on OPTIONS preflight and POST requests identically to Hono v5", async () => {
    const corsCases: Request[] = [
      // Allowed subdomain OPTIONS preflight
      new Request("http://localhost/cors-fn/echo", {
        method: "OPTIONS",
        headers: {
          Origin: "https://dash.trusted.example",
          "Access-Control-Request-Method": "POST",
        },
      }),
      // Disallowed origin OPTIONS preflight
      new Request("http://localhost/cors-fn/echo", {
        method: "OPTIONS",
        headers: {
          Origin: "https://attacker.example",
          "Access-Control-Request-Method": "POST",
        },
      }),
      // Allowed POST request
      new Request("http://localhost/cors-fn/echo", {
        method: "POST",
        headers: {
          Origin: "https://shop.trusted.example",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ item: 1 }),
      }),
      // Fallback origin via header inspection in origin(origin, c)
      new Request("http://localhost/cors-fn/echo", {
        method: "POST",
        headers: {
          Origin: "https://other.example",
          "x-fallback-origin": "1",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ item: 2 }),
      }),
    ];

    for (const req of corsCases) {
      const [hRes, pRes] = await Promise.all([
        honoFullApp.fetch(req.clone()),
        pyrisFullApp.fetch(req.clone()),
      ]);
      expect(pRes.status).toBe(hRes.status);
      for (const hdr of [
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-expose-headers",
        "access-control-max-age",
        "vary",
        "x-rate-remaining",
      ]) {
        expect(pRes.headers.get(hdr)).toBe(hRes.headers.get(hdr));
      }
      expect(await pRes.text()).toBe(await hRes.text());
    }
  });

  test("handles hono/serve-static custom mimes, precompressed negotiation, traversal guards, Response pass-through & POST fallthrough vs Hono v5", async () => {
    honoStaticTrace.found.length = 0;
    honoStaticTrace.notFound.length = 0;
    pyrisStaticTrace.found.length = 0;
    pyrisStaticTrace.notFound.length = 0;

    const staticRequests: Request[] = [
      // Directory index resolution (`isDir` -> index.html)
      new Request("http://localhost/static/docs"),
      // Custom MIME (`application/wasm`)
      new Request("http://localhost/static/engine.wasm"),
      // Precompressed negotiation: prefers br over gzip when both accepted
      new Request("http://localhost/static/app.js", {
        headers: { "Accept-Encoding": "gzip, br" },
      }),
      // Precompressed negotiation: respects q=0 exclusion on br and selects gzip
      new Request("http://localhost/static/app.js", {
        headers: { "Accept-Encoding": "br;q=0, gzip;q=0.9" },
      }),
      // Non-compressible image/png ignores `.br` sibling
      new Request("http://localhost/static/logo.png", {
        headers: { "Accept-Encoding": "br, gzip" },
      }),
      // HEAD on static file returns headers + empty body
      new Request("http://localhost/static/app.js", {
        method: "HEAD",
        headers: { "Accept-Encoding": "br" },
      }),
      // Direct Response instance returned from getContent (`206 Partial Content` + statusText + multiple Set-Cookie)
      new Request("http://localhost/static/range.bin"),
      // Traversal / percent-encoded path guards inside /static/* -> onNotFound + 404
      new Request("http://localhost/static/%252e%252e/secret.txt"),
      new Request("http://localhost/static/bad%20percent.txt"),
      new Request("http://localhost/static/missing.txt"),
      // POST falls through serveStatic via next() to `app.post("/static/app.js", ...)`
      new Request("http://localhost/static/app.js", { method: "POST" }),
    ];

    for (const req of staticRequests) {
      const [hRes, pRes] = await Promise.all([
        honoFullApp.fetch(req.clone()),
        pyrisFullApp.fetch(req.clone()),
      ]);
      expect(pRes.status).toBe(hRes.status);
      expect(pRes.statusText).toBe(hRes.statusText);
      const normCt = (ct: string | null) =>
        ct?.startsWith("application/json") ? "application/json" : ct;
      expect(normCt(pRes.headers.get("content-type"))).toBe(
        normCt(hRes.headers.get("content-type")),
      );
      expect(pRes.headers.get("content-encoding")).toBe(hRes.headers.get("content-encoding"));
      expect(pRes.headers.get("vary")).toBe(hRes.headers.get("vary"));
      expect(pRes.headers.get("content-range")).toBe(hRes.headers.get("content-range"));
      expect(pRes.headers.get("x-static-hit")).toBe(hRes.headers.get("x-static-hit"));
      expect(pRes.headers.getSetCookie()).toEqual(hRes.headers.getSetCookie());
      expect(new Uint8Array(await pRes.arrayBuffer())).toEqual(
        new Uint8Array(await hRes.arrayBuffer()),
      );
    }

    expect(pyrisStaticTrace).toEqual(honoStaticTrace);
  });
});
