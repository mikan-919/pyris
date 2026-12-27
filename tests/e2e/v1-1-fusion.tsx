import { Hono } from "hono";
import { createFactory } from "hono/factory";
import { cors } from "hono/cors";
import { csrf } from "hono/csrf";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { poweredBy } from "hono/powered-by";
import { requestId } from "hono/request-id";
import { zValidator } from "@hono/zod-validator";
import { z } from "zod";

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

export default app;
