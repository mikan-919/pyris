import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { sign } from "hono/jwt";

const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;

describe("Top-level const folding for auth & CORS Zero-Context middlewares", () => {
  test("fuses jwt, bearerAuth, basicAuth, combine, and cors using top-level const identifiers with --fail-on-fallback and Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/const-auth-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;
    const secret = "pyris-const-secret-key";

    const src = `
import { Hono } from "hono";
import { jwt } from "hono/jwt";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { cors } from "hono/cors";
import { except, some } from "hono/combine";

const app = new Hono();
const BASE_SECRET = ${JSON.stringify(secret)};
const secret = BASE_SECRET;
const alg = "HS256";
const API_TOKEN = \`tok-alpha\`;
const ALT_TOKEN = "tok-beta";
const AUTH_REALM = "Pyris Realm";
const ADMIN_USER = "admin";
const ADMIN_PASS = "s3cr3t";
const ALLOWED_ORIGIN = "https://app.example.com";

app.use("/jwt/*", jwt({ secret, alg }));
app.get("/jwt/me", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

app.use("/bearer/*", bearerAuth({ token: API_TOKEN }));
app.get("/bearer/ok", (c) => c.text("bearer-ok"));

app.use("/bearer-multi/*", bearerAuth({ token: [API_TOKEN, ALT_TOKEN], realm: AUTH_REALM }));
app.get("/bearer-multi/ok", (c) => c.text("multi-ok"));

app.use("/basic/*", basicAuth({ username: ADMIN_USER, password: ADMIN_PASS, realm: AUTH_REALM }));
app.get("/basic/ok", (c) => c.text("basic-ok"));

app.use("/comb/*", some(bearerAuth({ token: API_TOKEN }), jwt({ secret: BASE_SECRET, alg })));
app.get("/comb/ok", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

app.use("/exc/*", except((c) => c.req.header("x-open") === "1", jwt({ secret, alg })));
app.get("/exc/ok", (c) => c.json({ sub: c.get("jwtPayload")?.sub ?? null }));

app.use("/cors/*", cors({ origin: ALLOWED_ORIGIN }));
app.get("/cors/ok", (c) => c.text("cors-ok"));

export default app;
`;

    try {
      writeFileSync(srcPath, src);
      const build = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "--fail-on-fallback", "-o", outPath],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      if (build.exitCode !== 0) {
        throw new Error(
          `pyris build failed (${build.exitCode}):\n${build.stdout.toString()}\n${build.stderr.toString()}`,
        );
      }
      const code = readFileSync(outPath, "utf8");
      expect(code).not.toContain("__PyrisContext");
      expect(code).not.toContain("hono/jwt");
      expect(code).not.toContain("hono/bearer-auth");
      expect(code).not.toContain("hono/basic-auth");
      expect(code).not.toContain("hono/combine");
      expect(code).not.toContain("hono/cors");

      const honoMod = await import(`${srcPath}?h=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?p=${Date.now()}`);
      const validJwt = await sign({ sub: "u-const" }, secret, "HS256");
      const basicGood = "Basic " + btoa("admin:s3cr3t");
      const basicBad = "Basic " + btoa("admin:wrong");

      const cases: Array<[string, Request]> = [
        ["jwt no-auth", new Request("http://localhost/jwt/me")],
        ["jwt ok", new Request("http://localhost/jwt/me", { headers: { Authorization: `Bearer ${validJwt}` } })],
        ["jwt bad", new Request("http://localhost/jwt/me", { headers: { Authorization: "Bearer bad.tok.sig" } })],
        ["bearer no-auth", new Request("http://localhost/bearer/ok")],
        ["bearer ok", new Request("http://localhost/bearer/ok", { headers: { Authorization: "Bearer tok-alpha" } })],
        ["bearer-multi ok2", new Request("http://localhost/bearer-multi/ok", { headers: { Authorization: "Bearer tok-beta" } })],
        ["bearer-multi no-auth", new Request("http://localhost/bearer-multi/ok")],
        ["basic no-auth", new Request("http://localhost/basic/ok")],
        ["basic bad", new Request("http://localhost/basic/ok", { headers: { Authorization: basicBad } })],
        ["basic ok", new Request("http://localhost/basic/ok", { headers: { Authorization: basicGood } })],
        ["comb bearer ok", new Request("http://localhost/comb/ok", { headers: { Authorization: "Bearer tok-alpha" } })],
        ["comb jwt ok", new Request("http://localhost/comb/ok", { headers: { Authorization: `Bearer ${validJwt}` } })],
        ["comb bad", new Request("http://localhost/comb/ok", { headers: { Authorization: "Bearer wrong" } })],
        ["exc bypass", new Request("http://localhost/exc/ok", { headers: { "x-open": "1" } })],
        ["exc jwt ok", new Request("http://localhost/exc/ok", { headers: { Authorization: `Bearer ${validJwt}` } })],
        ["exc no-auth", new Request("http://localhost/exc/ok")],
        ["cors allowed", new Request("http://localhost/cors/ok", { headers: { Origin: "https://app.example.com" } })],
        ["cors denied", new Request("http://localhost/cors/ok", { headers: { Origin: "https://evil.example.com" } })],
      ];

      for (const [label, req] of cases) {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(pRes.headers.get("www-authenticate"), `${label} www-authenticate`).toBe(
          hRes.headers.get("www-authenticate"),
        );
        expect(pRes.headers.get("access-control-allow-origin"), `${label} acao`).toBe(
          hRes.headers.get("access-control-allow-origin"),
        );
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("never folds mutable let bindings so runtime mutations preserve Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/const-auth-let-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;

    const src = `
import { Hono } from "hono";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
let tok = "initial-tok";
tok = "mutated-tok";

app.use("/mut/*", bearerAuth({ token: tok }));
app.get("/mut/ok", (c) => c.text("ok"));

export default app;
`;

    try {
      writeFileSync(srcPath, src);
      const build = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "-o", outPath],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      expect(build.exitCode).toBe(0);

      const honoMod = await import(`${srcPath}?h=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?p=${Date.now()}`);

      for (const hdr of ["Bearer initial-tok", "Bearer mutated-tok"]) {
        const req = new Request("http://localhost/mut/ok", { headers: { Authorization: hdr } });
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, hdr).toBe(hRes.status);
        expect(await pRes.text(), hdr).toBe(await hRes.text());
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses top-level const numeric & string-array options across bodyLimit, timeout, prettyJSON, requestId, cors, bearerAuth, and ipRestriction with --fail-on-fallback and Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/const-num-arr-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;

    const src = `
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { timeout } from "hono/timeout";
import { prettyJSON } from "hono/pretty-json";
import { requestId } from "hono/request-id";
import { cors } from "hono/cors";
import { bearerAuth } from "hono/bearer-auth";
import { ipRestriction } from "hono/ip-restriction";

const app = new Hono();
const BASE_LIMIT = 16;
const MAX_BODY = BASE_LIMIT * 2;
const TIMEOUT_MS = 40;
const JSON_SPACE = 2;
const REQ_ID_LEN = 12;
const REQ_ID_HDR = "X-Trace-Id";
const ORIGIN_A = "https://a.example";
const ORIGINS = [ORIGIN_A, "https://b.example"] as const;
const ALLOW_METHODS = ["GET", "POST"];
const ALLOW_HEADERS = ["X-Api-Key"];
const EXPOSE_HEADERS = ["X-Total"];
const CORS_MAX_AGE = 600;
const TOKENS = ["tok-arr-1", "tok-arr-2"];
const DENY_IPS = ["10.0.0.9"];
const ALLOW_IPS = ["10.0.0.0/24"];

app.use("/upload/*", bodyLimit({ maxSize: MAX_BODY }));
app.post("/upload/data", async (c) => c.text(await c.req.text()));

app.use("/timed/*", timeout(TIMEOUT_MS));
app.get("/timed/fast", (c) => c.text("fast-ok"));
app.get("/timed/slow", async (c) => {
  await new Promise((r) => setTimeout(r, 90));
  return c.text("late");
});

app.use("/pretty/*", prettyJSON({ space: JSON_SPACE }));
app.get("/pretty/data", (c) => c.json({ ok: true, n: 1 }));

app.use("/rid/*", requestId({ limitLength: REQ_ID_LEN, headerName: REQ_ID_HDR }));
app.get("/rid/echo", (c) => c.text(c.get("requestId")));

app.use("/cors/*", cors({
  origin: ORIGINS,
  allowMethods: ALLOW_METHODS,
  allowHeaders: ALLOW_HEADERS,
  exposeHeaders: EXPOSE_HEADERS,
  maxAge: CORS_MAX_AGE,
}));
app.get("/cors/ok", (c) => c.text("cors-ok"));

app.use("/tok/*", bearerAuth({ token: TOKENS }));
app.get("/tok/ok", (c) => c.text("tok-ok"));

app.use("/ip/*", ipRestriction((c) => c.req.header("x-ip") ?? "", {
  denyList: DENY_IPS,
  allowList: ALLOW_IPS,
}));
app.get("/ip/ok", (c) => c.text("ip-ok"));

export default app;
`;

    try {
      writeFileSync(srcPath, src);
      const build = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "--fail-on-fallback", "-o", outPath],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      if (build.exitCode !== 0) {
        throw new Error(
          `pyris build failed (${build.exitCode}):\n${build.stdout.toString()}\n${build.stderr.toString()}`,
        );
      }
      const code = readFileSync(outPath, "utf8");
      expect(code).not.toContain("__PyrisContext");
      for (const mod of [
        "hono/body-limit",
        "hono/timeout",
        "hono/pretty-json",
        "hono/request-id",
        "hono/cors",
        "hono/bearer-auth",
        "hono/ip-restriction",
      ]) {
        expect(code).not.toContain(mod);
      }

      const honoMod = await import(`${srcPath}?h=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?p=${Date.now()}`);

      const cases: Array<{ name: string; req: () => Request; checkHeaders?: string[] }> = [
        { name: "upload small", req: () => new Request("http://localhost/upload/data", { method: "POST", body: "hello" }) },
        { name: "upload too large", req: () => new Request("http://localhost/upload/data", { method: "POST", body: "x".repeat(40) }) },
        { name: "timed fast", req: () => new Request("http://localhost/timed/fast") },
        { name: "timed slow 504", req: () => new Request("http://localhost/timed/slow") },
        { name: "pretty default", req: () => new Request("http://localhost/pretty/data") },
        { name: "pretty enabled", req: () => new Request("http://localhost/pretty/data?pretty") },
        {
          name: "requestId within limitLength",
          req: () => new Request("http://localhost/rid/echo", { headers: { "X-Trace-Id": "trace-12345" } }),
          checkHeaders: ["x-trace-id"],
        },
        {
          name: "cors preflight allowed",
          req: () => new Request("http://localhost/cors/ok", {
            method: "OPTIONS",
            headers: { Origin: "https://b.example", "Access-Control-Request-Method": "POST" },
          }),
          checkHeaders: [
            "access-control-allow-origin",
            "access-control-allow-methods",
            "access-control-allow-headers",
            "access-control-max-age",
          ],
        },
        {
          name: "cors get allowed",
          req: () => new Request("http://localhost/cors/ok", { headers: { Origin: "https://a.example" } }),
          checkHeaders: ["access-control-allow-origin", "access-control-expose-headers"],
        },
        {
          name: "cors get denied",
          req: () => new Request("http://localhost/cors/ok", { headers: { Origin: "https://evil.example" } }),
          checkHeaders: ["access-control-allow-origin"],
        },
        { name: "bearer arr 1", req: () => new Request("http://localhost/tok/ok", { headers: { Authorization: "Bearer tok-arr-1" } }) },
        { name: "bearer arr 2", req: () => new Request("http://localhost/tok/ok", { headers: { Authorization: "Bearer tok-arr-2" } }) },
        { name: "bearer arr bad", req: () => new Request("http://localhost/tok/ok", { headers: { Authorization: "Bearer nope" } }) },
        { name: "ip allowed", req: () => new Request("http://localhost/ip/ok", { headers: { "x-ip": "10.0.0.5" } }) },
        { name: "ip denied", req: () => new Request("http://localhost/ip/ok", { headers: { "x-ip": "10.0.0.9" } }) },
        { name: "ip outside allowList", req: () => new Request("http://localhost/ip/ok", { headers: { "x-ip": "192.168.1.5" } }) },
      ];

      for (const tc of cases) {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(tc.req()),
          pyrisMod.default.fetch(tc.req()),
        ]);
        expect(pRes.status, tc.name).toBe(hRes.status);
        expect(await pRes.text(), tc.name).toBe(await hRes.text());
        for (const hdr of tc.checkHeaders ?? []) {
          expect(pRes.headers.get(hdr), `${tc.name} [${hdr}]`).toBe(hRes.headers.get(hdr));
        }
      }

      // Over-limit requestId (> 12 chars) must be rejected and replaced with a fresh UUID by both Hono & Pyris
      const overReq = () =>
        new Request("http://localhost/rid/echo", { headers: { "X-Trace-Id": "abcdefghijklmno" } });
      const [hOver, pOver] = await Promise.all([
        honoMod.default.fetch(overReq()),
        pyrisMod.default.fetch(overReq()),
      ]);
      const hOverText = await hOver.text();
      const pOverText = await pOver.text();
      expect(pOver.status).toBe(hOver.status);
      expect(hOverText).not.toBe("abcdefghijklmno");
      expect(pOverText).not.toBe("abcdefghijklmno");
      expect(pOverText.length).toBe(hOverText.length);
      expect(pOver.headers.get("x-trace-id")).toBe(pOverText);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("never folds mutated const arrays so runtime array.push() preserves Hono v5 parity", async () => {
    const dir = mkdtempSync(new URL("./dist/const-mut-arr-", import.meta.url).pathname);
    const srcPath = `${dir}/app.ts`;
    const outPath = `${dir}/app.pyris.js`;

    const src = `
import { Hono } from "hono";
import { bearerAuth } from "hono/bearer-auth";

const app = new Hono();
const TOKENS = ["tok-init"];
TOKENS.push("tok-pushed");

app.use("/mut-arr/*", bearerAuth({ token: TOKENS }));
app.get("/mut-arr/ok", (c) => c.text("ok"));

export default app;
`;

    try {
      writeFileSync(srcPath, src);
      const build = Bun.spawnSync(
        [pyrisBin, "build", srcPath, "-o", outPath],
        { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" },
      );
      expect(build.exitCode).toBe(0);

      const honoMod = await import(`${srcPath}?h=${Date.now()}`);
      const pyrisMod = await import(`${outPath}?p=${Date.now()}`);

      for (const hdr of ["Bearer tok-init", "Bearer tok-pushed", "Bearer bad"]) {
        const req = new Request("http://localhost/mut-arr/ok", { headers: { Authorization: hdr } });
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, hdr).toBe(hRes.status);
        expect(await pRes.text(), hdr).toBe(await hRes.text());
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
