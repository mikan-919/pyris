import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
    expect(src).toContain("Promise<PyrisResponse<{ postId: number }>>");
    expect(src).toContain("Promise<PyrisResponse<{ type: string }>>");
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

  test("infers zValidator & hono/validator input schemas (json, query, param, header) and c.req.valid() response types with tsc verification", async () => {
    const dir = mkdtempSync(new URL("./dist/rpc-schema-", import.meta.url).pathname);
    try {
      const appSrc = `
import { Hono } from "hono";
import { validator } from "hono/validator";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

const CreateUserSchema = z.object({
  name: z.string().min(1),
  role: z.enum(["admin", "member"]).default("member"),
  tags: z.array(z.string()).optional(),
});

const SearchQuerySchema = z.object({
  q: z.string(),
  limit: z.coerce.number().default(10),
});

const HeaderSchema = z.object({
  "x-tenant-id": z.string(),
});

const app = new Hono();

app.post(
  "/users",
  zValidator("header", HeaderSchema),
  zValidator("json", CreateUserSchema),
  (c) => {
    const payload = c.req.valid("json");
    const hdr = c.req.valid("header");
    return c.json({ ok: true, tenant: hdr["x-tenant-id"], ...payload }, 201);
  },
);

app.get(
  "/users/search",
  zValidator("query", SearchQuerySchema),
  (c) => {
    const { q, limit } = c.req.valid("query");
    return c.json({ query: q, limit, exact: limit > 0 });
  },
);

app.post(
  "/notes",
  validator("json", (value: any, c) => {
    const title = value.title;
    if (!title || typeof title !== "string") {
      return c.json({ error: "title required" }, 400);
    }
    const pinned = Boolean(value.pinned ?? false);
    return { title: title.trim(), pinned };
  }),
  (c) => {
    const note = c.req.valid("json");
    return c.json({ saved: note });
  },
);

const QueryFilterSchema = z.object({
  keyword: z.string().min(1),
  includeArchived: z.boolean().default(false),
});

app.query(
  "/users/query",
  zValidator("json", QueryFilterSchema),
  (c) => {
    const filter = c.req.valid("json");
    return c.json({ matched: filter.keyword, archived: filter.includeArchived });
  },
);

export default app;
`;
      const entryPath = join(dir, "app.ts");
      const outJsPath = join(dir, "app.js");
      const clientTsPath = join(dir, "client.ts");
      const checkTsPath = join(dir, "typecheck.ts");
      const tsconfigPath = join(dir, "tsconfig.json");

      writeFileSync(entryPath, appSrc);

      const pyrisBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const buildProc = Bun.spawnSync([pyrisBin, "build", entryPath, "--fail-on-fallback", "-o", outJsPath]);
      expect(buildProc.exitCode).toBe(0);

      const clientProc = Bun.spawnSync([pyrisBin, "client", entryPath, "-o", clientTsPath]);
      expect(clientProc.exitCode).toBe(0);

      const clientCode = readFileSync(clientTsPath, "utf8");
      // Verify inferred input & output types in generated client
      expect(clientCode).toContain('json: { name: string; role?: "admin" | "member"; tags?: string[] }');
      expect(clientCode).toContain('headers: { "x-tenant-id": string } & Record<string, string>');
      expect(clientCode).toContain(
        'Promise<PyrisResponse<{ ok: boolean; tenant: string; name: string; role: "admin" | "member"; tags?: string[] }>>',
      );
      expect(clientCode).toContain("query: { limit?: number | string; q: string }");
      expect(clientCode).toContain("Promise<PyrisResponse<{ query: string; limit: number; exact: boolean }>>");
      expect(clientCode).toContain("json: { pinned?: boolean; title: string }");
      expect(clientCode).toContain("Promise<PyrisResponse<{ saved: { title: string; pinned: boolean } }>>");
      expect(clientCode).toContain("$query(args:");
      expect(clientCode).toContain("json: { includeArchived?: boolean; keyword: string }");
      expect(clientCode).toContain("Promise<PyrisResponse<{ matched: string; archived: boolean }>>");

      // Strict TypeScript compile check with both positive & @ts-expect-error negative assertions
      writeFileSync(
        tsconfigPath,
        JSON.stringify({
          compilerOptions: {
            target: "ES2022",
            module: "ESNext",
            moduleResolution: "bundler",
            strict: true,
            noEmit: true,
            skipLibCheck: true,
          },
          include: ["client.ts", "typecheck.ts"],
        }),
      );
      writeFileSync(
        checkTsPath,
        `
import { createClient } from "./client";
const api = createClient("http://localhost");

async function verifyTypes() {
  const created = await api.users.$post({
    headers: { "x-tenant-id": "acme" },
    json: { name: "Ada" },
  });
  const createdBody = await created.json();
  const roleCheck: "admin" | "member" = createdBody.role;
  const tenantCheck: string = createdBody.tenant;

  const found = await api.users.search.$get({ query: { q: "rust", limit: 5 } });
  const foundBody = await found.json();
  const limitNum: number = foundBody.limit;

  const note = await api.notes.$post({ json: { title: "hello" } });
  const noteBody = await note.json();
  const noteTitle: string = noteBody.saved.title;

  const qRes = await api.users.query.$query({ json: { keyword: "pyris" } });
  const qBody = await qRes.json();
  const qMatched: string = qBody.matched;
  const qArchived: boolean = qBody.archived;

  // @ts-expect-error missing required json & headers on /users
  await api.users.$post({});
  // @ts-expect-error invalid enum role on /users
  await api.users.$post({ headers: { "x-tenant-id": "acme" }, json: { name: "Ada", role: "guest" } });
  // @ts-expect-error missing required q in search query
  await api.users.search.$get({ query: { limit: 5 } });
  // @ts-expect-error missing required keyword in $query json body
  await api.users.query.$query({ json: { includeArchived: true } });

  return { roleCheck, tenantCheck, limitNum, noteTitle, qMatched, qArchived };
}
void verifyTypes;
`,
      );

      const tscProc = Bun.spawnSync(["bunx", "--bun", "tsc", "-p", tsconfigPath], {
        cwd: process.cwd(),
      });
      if (tscProc.exitCode !== 0) {
        throw new Error(
          `tsc failed:\n${tscProc.stdout.toString()}\n${tscProc.stderr.toString()}\nClient:\n${clientCode}`,
        );
      }

      // Live runtime execution against compiled Zero-Context app
      const compiledMod = await import(`${outJsPath}?t=${Date.now()}`);
      const clientMod = await import(`${clientTsPath}?t=${Date.now()}`);
      const liveClient = clientMod.createClient("http://localhost", {
        fetch: ((input: RequestInfo | URL, init?: RequestInit) =>
          compiledMod.default.fetch(new Request(input, init))) as typeof fetch,
      });

      const uRes = await liveClient.users.$post({
        headers: { "x-tenant-id": "t-42" },
        json: { name: "Mikan" },
      });
      expect(uRes.status).toBe(201);
      expect(await uRes.json()).toEqual({
        ok: true,
        tenant: "t-42",
        name: "Mikan",
        role: "member",
      });

      const sRes = await liveClient.users.search.$get({ query: { q: "pyris", limit: "25" } });
      expect(sRes.status).toBe(200);
      expect(await sRes.json()).toEqual({ query: "pyris", limit: 25, exact: true });

      const nRes = await liveClient.notes.$post({ json: { title: "  AOT RPC  " } });
      expect(nRes.status).toBe(200);
      expect(await nRes.json()).toEqual({ saved: { title: "AOT RPC", pinned: false } });

      const qLiveRes = await liveClient.users.query.$query({ json: { keyword: "edge-rpc" } });
      expect(qLiveRes.status).toBe(200);
      expect(await qLiveRes.json()).toEqual({ matched: "edge-rpc", archived: false });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("infers Hono v5 defineHandler (Form 1 & Form 2 Standard Schema param/query/header/json/body/response) types with tsc verification", async () => {
    const dir = mkdtempSync(new URL("./dist/rpc-dh-", import.meta.url).pathname);
    try {
      const appSrc = `
import { Hono } from "hono";
import { defineHandler } from "hono/handler";
import { z } from "zod";

const ParamSchema = z.object({ id: z.coerce.number() });
const QuerySchema = z.object({ q: z.string(), limit: z.coerce.number().default(10) });
const HeaderSchema = z.object({ "x-client-key": z.string() });
const JsonSchema = z.object({ title: z.string(), tags: z.array(z.string()).optional() });
const BodySchema = z.object({ msg: z.string() });
const RespSchema = z.object({ itemId: z.number(), label: z.string(), count: z.number() });

const form1Handler = defineHandler(() => ({ status: "ok", count: 3 }));

const form2WithResp = defineHandler({
  param: ParamSchema,
  query: QuerySchema,
  header: HeaderSchema,
  json: JsonSchema,
  response: RespSchema,
})((c, { param, query, header, json }) => ({
  itemId: param.id,
  label: header["x-client-key"] + ":" + query.q + ":" + json.title,
  count: query.limit,
}));

const form2Inferred = defineHandler({
  query: QuerySchema,
  json: JsonSchema,
})((c, { query, json }) => ({
  q: query.q,
  ...json,
  ok: true,
}));

const form2Body = defineHandler({
  body: BodySchema,
})((c, { body }) => ({
  received: body.msg,
}));

const app = new Hono();
app.get("/dh1/status", form1Handler);
app.post("/dh2/items/:id", form2WithResp);
app.post("/dh2/inferred", form2Inferred);
app.post("/dh2/body", form2Body);
export default app;
`;
      const appPath = join(dir, "app.ts");
      const outJsPath = join(dir, "app.js");
      const clientTsPath = join(dir, "app.client.ts");
      const checkTsPath = join(dir, "check.ts");
      const tsconfigPath = join(dir, "tsconfig.json");
      writeFileSync(appPath, appSrc);

      const cliBin = new URL("../../target/debug/pyris", import.meta.url).pathname;
      const buildProc = Bun.spawnSync([cliBin, "build", appPath, "-o", outJsPath, "--fail-on-fallback"], {
        cwd: process.cwd(),
      });
      if (buildProc.exitCode !== 0) {
        throw new Error(`pyris build failed:\n${buildProc.stderr.toString()}`);
      }
      const clientProc = Bun.spawnSync([cliBin, "client", appPath, "-o", clientTsPath], {
        cwd: process.cwd(),
      });
      if (clientProc.exitCode !== 0) {
        throw new Error(`pyris client failed:\n${clientProc.stderr.toString()}`);
      }

      const clientCode = readFileSync(clientTsPath, "utf8");
      expect(clientCode).toContain("Promise<PyrisResponse<{ status: string; count: number }>>");
      expect(clientCode).toContain("Promise<PyrisResponse<{ count: number; itemId: number; label: string }>>");
      expect(clientCode).toContain("Promise<PyrisResponse<{ q: string; tags?: string[]; title: string; ok: boolean }>>");
      expect(clientCode).toContain("Promise<PyrisResponse<{ received: string }>>");

      writeFileSync(
        tsconfigPath,
        JSON.stringify({
          compilerOptions: {
            strict: true,
            noEmit: true,
            target: "ES2022",
            module: "ESNext",
            moduleResolution: "bundler",
            skipLibCheck: true,
          },
          files: [clientTsPath, checkTsPath],
        }),
      );
      writeFileSync(
        checkTsPath,
        `
import { createClient } from "./app.client";

async function verifyDefineHandlerTypes() {
  const api = createClient("http://localhost");

  const r1 = await api.dh1.status.$get();
  const d1 = await r1.json();
  const statusStr: string = d1.status;
  const countNum: number = d1.count;

  const r2 = await api.dh2.items[":id"].$post({
    param: { id: 42 },
    query: { q: "search" },
    headers: { "x-client-key": "k1" },
    json: { title: "hello" },
  });
  const d2 = await r2.json();
  const itemId: number = d2.itemId;
  const label: string = d2.label;

  const r3 = await api.dh2.inferred.$post({
    query: { q: "abc", limit: 5 },
    json: { title: "t1", tags: ["a"] },
  });
  const d3 = await r3.json();
  const qVal: string = d3.q;
  const titleVal: string = d3.title;
  const okVal: boolean = d3.ok;

  const r4Json = await api.dh2.body.$post({ json: { msg: "from-json" } });
  const r4Form = await api.dh2.body.$post({ form: { msg: "from-form" } });
  const d4 = await r4Json.json();
  const recvStr: string = d4.received;

  // @ts-expect-error missing required header x-client-key
  await api.dh2.items[":id"].$post({ param: { id: 1 }, query: { q: "x" }, json: { title: "t" } });
  // @ts-expect-error wrong type for title
  await api.dh2.inferred.$post({ query: { q: "x" }, json: { title: 123 } });
  // @ts-expect-error wrong type for body.msg
  await api.dh2.body.$post({ json: { msg: 999 } });

  return { statusStr, countNum, itemId, label, qVal, titleVal, okVal, recvStr, r4Form };
}
void verifyDefineHandlerTypes;
`,
      );

      const tscProc = Bun.spawnSync(["bunx", "--bun", "tsc", "-p", tsconfigPath], {
        cwd: process.cwd(),
      });
      if (tscProc.exitCode !== 0) {
        throw new Error(
          `tsc failed:\n${tscProc.stdout.toString()}\n${tscProc.stderr.toString()}\nClient:\n${clientCode}`,
        );
      }

      const compiledMod = await import(`${outJsPath}?t=${Date.now()}`);
      const clientMod = await import(`${clientTsPath}?t=${Date.now()}`);
      const liveClient = clientMod.createClient("http://localhost", {
        fetch: ((input: RequestInfo | URL, init?: RequestInit) =>
          compiledMod.default.fetch(new Request(input, init))) as typeof fetch,
      });

      const live1 = await liveClient.dh1.status.$get();
      expect(live1.status).toBe(200);
      expect(await live1.json()).toEqual({ status: "ok", count: 3 });

      const live2 = await liveClient.dh2.items[":id"].$post({
        param: { id: "42" },
        query: { q: "pyris" },
        headers: { "x-client-key": "k1" },
        json: { title: "v5" },
      });
      expect(live2.status).toBe(200);
      expect(await live2.json()).toEqual({ itemId: 42, label: "k1:pyris:v5", count: 10 });

      const live3 = await liveClient.dh2.inferred.$post({
        query: { q: "rust" },
        json: { title: "aot", tags: ["fast"] },
      });
      expect(live3.status).toBe(200);
      expect(await live3.json()).toEqual({ q: "rust", title: "aot", tags: ["fast"], ok: true });

      const live4 = await liveClient.dh2.body.$post({ form: { msg: "form-ok" } });
      expect(live4.status).toBe(200);
      expect(await live4.json()).toEqual({ received: "form-ok" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses defineHandler Form 2 with app.onError Zero-Context (Pyris === Hono v5) & infers inline validator RPC client types with tsc", async () => {
    const dir = mkdtempSync(new URL("./dist/rpc-dh-onerror-", import.meta.url).pathname);
    try {
      const appSrc = `
import { Hono } from "hono";
import { defineHandler } from "hono/handler";
import { z } from "zod";

const app = new Hono();
app.onError((err, c) => c.json({ caught: err.message, status: (err as any).status ?? 500 }, 418));

app.post(
  "/schema",
  defineHandler({
    json: z.object({ n: z.number() }),
    response: z.object({ ok: z.boolean() }),
  })((_c, { json }) => ({ ok: json.n > 0 ? true : ("bad" as any) }))
);

app.post(
  "/inline",
  defineHandler({
    query: (v: Record<string, string>) => ({
      q: String(v.q ?? ""),
      page: Number(v.page ?? 1),
    }),
    json: (v: Record<string, unknown>, c) => {
      if (!v || typeof v.name !== "string") return c.text("missing-name", 400);
      if (v.name === "boom") throw new Error("boom-inline");
      return { name: String(v.name), active: Boolean(v.active) };
    },
  })((_c, { query, json }) => ({
    q: query.q,
    page: query.page,
    name: json.name,
    active: json.active,
  }))
);

app.get(
  "/wrapped",
  defineHandler({
    response: (r: unknown) => ({ wrapped: true, data: r }),
  })(() => ({ id: "abc", count: 7 }))
);

export default app;
`;
      const appPath = `${dir}/app.ts`;
      const outJsPath = `${dir}/app.compiled.js`;
      const clientTsPath = `${dir}/client.ts`;
      const verifyTsPath = `${dir}/verify.ts`;
      const tsconfigPath = `${dir}/tsconfig.json`;
      writeFileSync(appPath, appSrc);

      const buildProc = Bun.spawnSync(
        ["cargo", "run", "-q", "-p", "pyris-cli", "--", "build", appPath, "--fail-on-fallback", "-o", outJsPath],
        { cwd: process.cwd() },
      );
      expect(buildProc.exitCode).toBe(0);

      const clientProc = Bun.spawnSync(
        ["cargo", "run", "-q", "-p", "pyris-cli", "--", "client", appPath, "-o", clientTsPath],
        { cwd: process.cwd() },
      );
      expect(clientProc.exitCode).toBe(0);

      const clientCode = readFileSync(clientTsPath, "utf8");
      expect(clientCode).toContain("wrapped: boolean");
      expect(clientCode).toContain("name: string");
      expect(clientCode).toContain("active: boolean");

      writeFileSync(
        tsconfigPath,
        JSON.stringify({
          compilerOptions: {
            target: "ES2022",
            module: "ESNext",
            moduleResolution: "bundler",
            strict: true,
            noEmit: true,
            skipLibCheck: true,
          },
          include: ["client.ts", "verify.ts"],
        }),
      );
      writeFileSync(
        verifyTsPath,
        `
import { createClient } from "./client";
async function check() {
  const api = createClient("http://localhost");
  const r1 = await api.inline.$post({ query: { q: "hi", page: 2 }, json: { name: "pyris", active: true } });
  const d1 = await r1.json();
  const qStr: string = d1.q;
  const pageNum: number = d1.page;
  const nameStr: string = d1.name;
  const activeBool: boolean = d1.active;

  const r2 = await api.wrapped.$get();
  const d2 = await r2.json();
  const wBool: boolean = d2.wrapped;
  const idStr: string = d2.data.id;
  const cntNum: number = d2.data.count;

  // @ts-expect-error wrong type for inline json.active
  await api.inline.$post({ json: { name: "pyris", active: "nope" } });

  return { qStr, pageNum, nameStr, activeBool, wBool, idStr, cntNum };
}
void check;
`,
      );

      const tscProc = Bun.spawnSync(["bunx", "--bun", "tsc", "-p", tsconfigPath], {
        cwd: process.cwd(),
      });
      if (tscProc.exitCode !== 0) {
        throw new Error(`tsc failed:\n${tscProc.stdout.toString()}\n${tscProc.stderr.toString()}\nClient:\n${clientCode}`);
      }

      // Differential Hono v5 parity across all 6 onError & Form 2 paths
      const honoMod = await import(`${appPath}?t=${Date.now()}`);
      const pyrisMod = await import(`${outJsPath}?t=${Date.now()}`);
      const cases: [string, Request][] = [
        ["schema-400", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n: "no" }) })],
        ["malformed-400", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: "{bad" })],
        ["resp-500", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n: -1 }) })],
        ["schema-200", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n: 5 }) })],
        ["inline-early-400", new Request("http://localhost/inline", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({}) })],
        ["inline-throw-418", new Request("http://localhost/inline", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "boom" }) })],
        ["inline-200", new Request("http://localhost/inline?q=hi&page=3", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "pyris", active: true }) })],
        ["wrapped-200", new Request("http://localhost/wrapped")],
      ];
      for (const [label, req] of cases) {
        const [hRes, pRes] = await Promise.all([
          honoMod.default.fetch(req.clone()),
          pyrisMod.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fuses defineHandler Form 2 with instanceof HTTPException onError (getResponse & custom branch) and sibling sub-router onError (Pyris === Hono v5)", async () => {
    const dir = mkdtempSync(new URL("./dist/rpc-dh-httpexc-", import.meta.url).pathname);
    try {
      // 1. Ternary `err instanceof HTTPException ? err.getResponse() : c.json(...)` with --fail-on-fallback
      const app1Src = `
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { defineHandler } from "hono/handler";
import { z } from "zod";

const app = new Hono();
app.onError((err, c) =>
  err instanceof HTTPException
    ? err.getResponse()
    : c.json({ unhandled: err.message }, 500)
);

app.post(
  "/schema",
  defineHandler({
    json: z.object({ n: z.number() }),
    response: z.object({ ok: z.boolean() }),
  })((_c, { json }) => ({ ok: json.n > 0 ? true : ("bad" as any) }))
);

app.post(
  "/inline",
  defineHandler({
    json: (v: Record<string, unknown>, c) => {
      if (!v || typeof v.name !== "string") return c.text("bad-name", 400);
      if (v.name === "boom") throw new Error("boom-inline");
      return { name: String(v.name) };
    },
  })((_c, { json }) => ({ name: json.name }))
);

export default app;
`;
      const app1Path = `${dir}/app1.ts`;
      const out1Path = `${dir}/app1.compiled.js`;
      writeFileSync(app1Path, app1Src);
      const build1 = Bun.spawnSync(
        ["cargo", "run", "-q", "-p", "pyris-cli", "--", "build", app1Path, "--fail-on-fallback", "-o", out1Path],
        { cwd: process.cwd() },
      );
      expect(build1.exitCode).toBe(0);

      const hono1 = await import(`${app1Path}?t=${Date.now()}`);
      const pyris1 = await import(`${out1Path}?t=${Date.now()}`);
      const cases1: [string, Request][] = [
        ["getResponse-schema-400", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n: "bad" }) })],
        ["getResponse-malformed-400", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: "{bad" })],
        ["getResponse-resp-500", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n: -1 }) })],
        ["getResponse-schema-200", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n: 3 }) })],
        ["getResponse-inline-early-400", new Request("http://localhost/inline", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({}) })],
        ["getResponse-inline-throw-500", new Request("http://localhost/inline", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "boom" }) })],
      ];
      for (const [label, req] of cases1) {
        const [hRes, pRes] = await Promise.all([
          hono1.default.fetch(req.clone()),
          pyris1.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      }

      // 2. Block `if (err instanceof HTTPException) { return c.json(..., err.status); }` with --fail-on-fallback
      const app2Src = `
import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { defineHandler } from "hono/handler";
import { z } from "zod";

const app = new Hono();
app.onError((err, c) => {
  if (err instanceof HTTPException) {
    return c.json({ httpExc: true, status: err.status, msg: err.message }, err.status);
  }
  return c.json({ httpExc: false, msg: err.message }, 500);
});

app.post(
  "/schema",
  defineHandler({
    json: z.object({ n: z.number() }),
    response: z.object({ ok: z.boolean() }),
  })((_c, { json }) => ({ ok: json.n > 0 ? true : ("bad" as any) }))
);

export default app;
`;
      const app2Path = `${dir}/app2.ts`;
      const out2Path = `${dir}/app2.compiled.js`;
      writeFileSync(app2Path, app2Src);
      const build2 = Bun.spawnSync(
        ["cargo", "run", "-q", "-p", "pyris-cli", "--", "build", app2Path, "--fail-on-fallback", "-o", out2Path],
        { cwd: process.cwd() },
      );
      expect(build2.exitCode).toBe(0);

      const hono2 = await import(`${app2Path}?t=${Date.now()}`);
      const pyris2 = await import(`${out2Path}?t=${Date.now()}`);
      const cases2: [string, Request][] = [
        ["block-schema-400", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n: "no" }) })],
        ["block-malformed-400", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: "{bad" })],
        ["block-resp-500", new Request("http://localhost/schema", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n: -2 }) })],
      ];
      for (const [label, req] of cases2) {
        const [hRes, pRes] = await Promise.all([
          hono2.default.fetch(req.clone()),
          pyris2.default.fetch(req.clone()),
        ]);
        expect(pRes.status, `${label} status`).toBe(hRes.status);
        expect(await pRes.text(), `${label} body`).toBe(await hRes.text());
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
