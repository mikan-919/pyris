import { Hono } from "hono";
import { createFactory } from "hono/factory";
import { composeHandlers, defineHandler, defineMiddleware } from "hono/handler";
import { cors } from "hono/cors";
import { csrf } from "hono/csrf";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { poweredBy } from "hono/powered-by";
import { requestId } from "hono/request-id";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";
import {
  importedAuthMw,
  importedDefineHandler,
  importedHandlers,
  importedTraceMw,
  sharedFactory,
} from "./v1-1-shared-mw";

export const traceLog: string[] = [];

async function lookupBearerToken(token: string): Promise<boolean> {
  await Promise.resolve();
  traceLog.push(`bearer:${token}`);
  return token === "tok_live_alpha" || token === "tok_live_beta";
}

async function checkBasicAccount(username: string, password: string): Promise<boolean> {
  await Promise.resolve();
  traceLog.push(`basic:${username}:${password}`);
  return username === "ops-admin" && password === "p@ss:with:colons:日本語";
}

async function recordPostAudit(entry: string): Promise<void> {
  await Promise.resolve();
  traceLog.push(entry);
}

const app = new Hono<{
  Bindings: { DEFAULT_ORIGIN?: string; CSRF_TRUSTED?: string };
  Variables: { traceTag: string; adminUser: string; requestId: string };
}>();

app.use("*", poweredBy({ serverName: "Pyris-v1.1" }));
app.use("*", requestId());

// 1a: Official cors() with dynamic callback origin
app.use(
  "*",
  cors({
    origin: (origin, c) => {
      if (origin.endsWith(".example.com")) return origin;
      if (origin === "https://legacy.partner.dev") return "https://partner.example.com";
      return c.env?.DEFAULT_ORIGIN ?? null;
    },
    allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    exposeHeaders: ["X-Trace-Summary", "X-Audit-Trail"],
    credentials: true,
    maxAge: 300,
  })
);

// 1b: Outer custom middleware with pre-next local const + post-next dynamic headers, status/header reads, append, and async audit
app.use("*", async (c, next) => {
  const traceTag = c.req.header("x-trace-tag") ?? "default";
  if (traceTag === "abort-outer") {
    return c.json({ aborted: "outer" }, 451);
  }
  c.set("traceTag", traceTag);
  await next();
  const ct = c.res.headers.get("content-type") ?? "none";
  const semi = ct.indexOf(";");
  const shortCt = semi === -1 ? ct : ct.slice(0, semi);
  c.header("X-Trace-Summary", `${traceTag}:${c.res.status}:${c.res.ok}:${shortCt}`);
  c.header("X-Audit-Trail", "outer", { append: true });
  if (!c.res.ok) {
    c.header("X-Non-Ok", String(c.res.status));
  } else {
    c.header("X-Drop-Me", undefined);
  }
  await recordPostAudit(`post-outer:${traceTag}:${c.res.status}`);
});

// 1b: Inner scoped custom middleware testing onion unwind order & inner guard short-circuit parity
app.use("/api/*", async (c, next) => {
  const gate = c.req.header("x-inner-gate");
  if (gate === "deny") {
    return c.json({ error: "inner-denied" }, 403);
  }
  await next();
  c.header("X-Audit-Trail", "inner", { append: true });
  await recordPostAudit(`post-inner:${c.get("traceTag")}:${c.res.status}`);
});

// 1a: Official bearerAuth({ verifyToken }) with async callback + custom realm
app.use(
  "/api/secure/*",
  bearerAuth({
    realm: "PyrisAPI",
    verifyToken: async (token, c) => {
      if (c.req.header("x-revoked") === "1") return false;
      return await lookupBearerToken(token);
    },
  })
);

// 1a: Official basicAuth({ verifyUser, onAuthSuccess }) with async callback + UTF-8/colon password parity
app.use(
  "/admin/*",
  basicAuth({
    realm: "Ops Console",
    invalidUserMessage: "Admin credentials required",
    verifyUser: async (username, password, c) => {
      if (c.req.header("x-maintenance") === "1") return false;
      return await checkBasicAccount(username, password);
    },
    onAuthSuccess: (c, username) => {
      c.set("adminUser", username);
    },
  })
);

// 1a: Official csrf({ origin: fn, secFetchSite: fn }) verifying short-circuit evaluation order
app.use(
  "/form/*",
  csrf({
    secFetchSite: (sfs) => {
      traceLog.push(`csrf-sfs:${sfs}`);
      return sfs === "same-origin";
    },
    origin: (origin, c) => {
      traceLog.push(`csrf-origin:${origin}`);
      return origin === (c.env?.CSRF_TRUSTED ?? "https://portal.example.com");
    },
  })
);

app.get("/api/public", (c) => {
  c.header("X-Drop-Me", "temporary");
  return c.json({ ok: true, trace: c.get("traceTag") });
});

app.get("/api/secure/items/:id", (c) => {
  const id = c.req.param("id");
  if (id === "missing") {
    return c.json({ error: "item-missing" }, 404);
  }
  return c.json({ id, trace: c.get("traceTag") });
});

app.get("/admin/whoami", (c) => {
  return c.json({
    admin: c.get("adminUser"),
    trace: c.get("traceTag"),
  });
});

app.get("/form/info", (c) => c.json({ form: "ready" }));
app.post("/form/submit", (c) => c.json({ submitted: true, trace: c.get("traceTag") }));

app.post("/tasks/bg", (c) => {
  c.executionCtx.waitUntil(recordPostAudit(`waitUntil:${c.get("traceTag")}`));
  return c.json({ queued: true }, 202);
});

// Zero-Context zValidator("header", ...) case-insensitive key mapping parity (mixed-case + .transform()/.pipe())
const MixedHeaderSchema = z.object({
  "X-Api-Key": z.string().min(4),
  "X-Client-Version": z.string().default("1.0"),
});

const TransformedHeaderSchema = z
  .object({
    "X-Batch-Size": z.coerce.number().int().positive(),
    "X-Dry-Run": z.enum(["true", "false"]).optional(),
  })
  .transform((v) => ({
    doubledBatch: v["X-Batch-Size"] * 2,
    dryRun: v["X-Dry-Run"] === "true",
  }));

app.get("/api/zval-hdr/plain", zValidator("header", MixedHeaderSchema), (c) => {
  const hdr = c.req.valid("header");
  return c.json({
    apiKey: hdr["X-Api-Key"],
    clientVersion: hdr["X-Client-Version"],
  });
});

app.get("/api/zval-hdr/transform", zValidator("header", TransformedHeaderSchema), (c) => {
  return c.json(c.req.valid("header"));
});

// Zero-Context createFactory({ defaultAppOptions, initApp }) parity (multiple createApp() instances + call-site strict override)
const tenantFactory = createFactory<{
  Bindings: { DEFAULT_ORIGIN?: string; CSRF_TRUSTED?: string };
  Variables: { traceTag: string; factoryRegion: string };
}>({
  defaultAppOptions: { strict: false },
  initApp: (instance) => {
    instance.use("*", async (c, next) => {
      const region = c.req.header("x-region") ?? "ap-northeast-1";
      c.set("factoryRegion", region);
      await next();
      c.header("X-Factory-Region", region);
    });
  },
});

const tenantSub = tenantFactory.createApp();
tenantSub.get("/info", (c) =>
  c.json({
    region: c.get("factoryRegion"),
    trace: c.get("traceTag"),
  })
);
tenantSub.query("/search", (c) =>
  c.json({
    method: c.req.method,
    region: c.get("factoryRegion"),
    tag: c.req.query("tag") ?? "none",
  })
);

const tenantStrictSub = tenantFactory.createApp({ strict: true });
tenantStrictSub.get("/exact", (c) =>
  c.json({
    strictSub: true,
    region: c.get("factoryRegion"),
  })
);

app.route("/api/factory", tenantSub);
app.route("/api/factory-strict", tenantStrictSub);

// Hono v5 HTTP QUERY method (`app.query(...)`) Zero-Context AOT parity (static + zValidator json + param)
const QuerySearchSchema = z.object({
  q: z.string().min(1),
  limit: z.number().int().positive().default(10),
});

app.query("/api/search", zValidator("json", QuerySearchSchema), (c) => {
  const body = c.req.valid("json");
  return c.json({
    method: c.req.method,
    q: body.q,
    limit: body.limit,
    trace: c.get("traceTag"),
  });
});

app.query("/api/catalog/:category", (c) =>
  c.json({
    method: c.req.method,
    category: c.req.param("category"),
    sort: c.req.query("sort") ?? "asc",
  })
);

// Zero-Context @hono/zod-validator `"form"` target & 3rd-argument custom hook parity
const FormSubmitSchema = z.object({
  title: z.string().min(2),
  "tags[]": z.array(z.string()).optional(),
});

const HookJsonSchema = z.object({
  email: z.string().includes("@"),
  age: z.number().int().min(18),
});

app.post("/api/zval-form", zValidator("form", FormSubmitSchema), (c) => {
  const form = c.req.valid("form");
  return c.json({
    title: form.title,
    tags: form["tags[]"] ?? [],
    trace: c.get("traceTag"),
  });
});

app.post(
  "/api/zval-hook",
  zValidator("json", HookJsonSchema, (result, c) => {
    if (!result.success) {
      return c.json(
        {
          customError: true,
          target: result.target,
          trace: c.get("traceTag"),
          issues: result.error.issues.length,
        },
        422
      );
    }
  }),
  (c) => {
    const data = c.req.valid("json");
    return c.json({ accepted: true, email: data.email, age: data.age });
  }
);

app.post(
  "/api/zval-form-hook",
  zValidator("form", FormSubmitSchema, (result, c) => {
    if (!result.success) {
      return c.text(`bad-form:${result.target}`, 422);
    }
  }),
  (c) => {
    const form = c.req.valid("form");
    return c.json({ ok: true, title: form.title });
  }
);

// Hono v5 defineHandler / defineMiddleware / composeHandlers & relative-imported factory/mw Zero-Context parity
const localDefineMw = defineMiddleware(async (c, next) => {
  c.header("x-define-mw", "local");
  await next();
});

const localDefinedJson = defineHandler(localDefineMw, (c) => ({
  mode: "defineHandler-obj",
  id: c.req.param("id"),
  trace: c.get("traceTag"),
}));

app.get("/api/dh/json/:id", localDefinedJson);
app.get("/api/dh/html", defineHandler(() => "<p>defined-html</p>"));
app.get("/api/dh/empty", defineHandler(() => null));
app.get(
  "/api/dh/composed",
  composeHandlers(importedTraceMw, (c) =>
    c.json({ composed: true, trace: c.get("traceTag") })
  )
);

app.get("/api/imported/auth", importedAuthMw, importedTraceMw, (c) =>
  c.json({ ok: true, user: (c as any).get("importedUser") })
);
app.get("/api/imported/defined", importedDefineHandler);
app.get("/api/imported/handlers", ...importedHandlers);

const sharedSub = sharedFactory.createApp();
sharedSub.get(
  "/ping",
  sharedFactory.defineHandler((c) => ({
    pong: true,
    path: c.req.path,
  }))
);
app.route("/api/shared-factory", sharedSub);

// Hono v5 defineHandler Form 2 (Standard Schema options object: param/query/header/cookie/form/json/body/response)
const DhParamSchema = z.object({ id: z.coerce.number().int().positive() });
const DhQuerySchema = z.object({ mode: z.enum(["ok", "bad-resp", "bypass"]).default("ok") });
const DhHeaderSchema = z.object({ "x-dh-client": z.string().min(2) });
const DhCookieSchema = z.object({ dh_sid: z.string().min(3) });
const DhJsonSchema = z.object({ name: z.string().min(2), count: z.number().int().min(1) });
const DhRespSchema = z.object({
  id: z.number(),
  name: z.string(),
  count: z.number(),
  client: z.string(),
  sid: z.string(),
  trace: z.string(),
});

const dhFullForm2 = defineHandler({
  param: DhParamSchema,
  query: DhQuerySchema,
  header: DhHeaderSchema,
  cookie: DhCookieSchema,
  json: DhJsonSchema,
  response: DhRespSchema,
})(localDefineMw, (c, { param, query, header, cookie, json }) => {
  if (query.mode === "bypass") {
    return c.text(`bypass:${param.id}`, 202);
  }
  if (query.mode === "bad-resp") {
    return { id: "not-a-number" } as any;
  }
  return {
    id: param.id,
    name: json.name,
    count: (c.req.valid("json") as { count: number }).count,
    client: header["x-dh-client"],
    sid: cookie.dh_sid,
    trace: c.get("traceTag"),
  };
});

app.post("/api/dh2/items/:id", dhFullForm2);

const DhBodySchema = z.object({ label: z.string().min(2) });
app.post(
  "/api/dh2/body",
  defineHandler({ body: DhBodySchema })((c, input) => ({
    kind: "body",
    label: input.body.label,
    trace: c.get("traceTag"),
  }))
);

app.post(
  "/api/dh2/form",
  defineHandler({ form: FormSubmitSchema })((_c, { form }) => ({
    kind: "form",
    title: form.title,
    tags: form["tags[]"] ?? [],
  }))
);

// Hono v5 defineHandler Form 2 with inline custom validator functions (sync, async, c.text/c.json early-return, mixed with Standard Schema, response transformer)
app.post(
  "/api/dh2/inline-fn/:id",
  defineHandler({
    param: DhParamSchema,
    query: (v: Record<string, string>, c) => {
      if (!v.tag) return c.text("missing tag", 400);
      return { tag: v.tag.trim().toLowerCase() };
    },
    json: async (v: Record<string, unknown>, c) => {
      await Promise.resolve();
      const title = typeof v.title === "string" ? v.title.trim() : "";
      if (!title) return c.json({ why: "empty title" }, 422);
      return { title };
    },
    response: (res: Record<string, unknown>) => ({ ...res, transformed: true }),
  })((c, { param, query, json }) => ({
    id: param.id,
    tag: query.tag,
    title: json.title,
    trace: c.get("traceTag"),
  }))
);

app.get(
  "/api/dh2/inline-fn-only",
  defineHandler({
    query: (v: Record<string, string>) => ({ q: (v.q ?? "none").toUpperCase() }),
  })((_c, { query }) => ({ upper: query.q }))
);

export default app;
