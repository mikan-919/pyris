import { Hono } from "hono";
import { cors } from "hono/cors";
import { etag } from "hono/etag";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { bearerAuth } from "hono/bearer-auth";
import { basicAuth } from "hono/basic-auth";
import { requestId } from "hono/request-id";
import { getCookie } from "hono/cookie";
import { HTTPException } from "hono/http-exception";

async function verifySession(sid: string) {
  return sid === "valid-tok" ? { id: "u1", role: "editor" } : null;
}

const app = new Hono();

app.use("*", poweredBy({ serverName: "Pyris" }));
app.use("*", secureHeaders());
app.use(
  "/api/*",
  cors({
    origin: "https://example.com",
    allowMethods: ["GET", "POST", "OPTIONS"],
    allowHeaders: ["Authorization", "Content-Type"],
  }),
);
app.use(
  "/cors-multi/*",
  cors({
    origin: ["https://a.example.com", "https://b.example.com"],
    allowMethods: ["GET", "POST"],
    exposeHeaders: ["X-Total"],
    credentials: true,
    maxAge: 300,
  }),
);
app.use("/etag/*", etag());
app.use("/secure/*", bearerAuth({ token: "top-secret" }));
app.use("/basic/*", basicAuth({ username: "admin", password: "pw", realm: "Vault" }));
app.use("/req-id/*", requestId({ limitLength: 36 }));
app.use("/ctx/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "public");
  c.set("role", "member");
  c.header("X-Ctx-Fused", "yes");
  await next();
});
app.use("/ctx/admin/*", async (c, next) => {
  c.set("role", "admin");
  c.set("session", getCookie(c, "sid") ?? "none");
  await next();
});
app.use("/guard/*", async (c, next) => {
  c.header("X-Guard-Pre", "checked");
  const key = c.req.header("x-api-key");
  if (key !== "secret-key") return c.json({ error: "Unauthorized" }, 401);
  c.set("apiKey", key);
  await next();
  c.header("X-Guard-Post", "after");
});
app.use("/guard/admin/*", async (c, next) => {
  const key = c.req.header("x-admin-key");
  if (key !== "root") throw new HTTPException(403, { message: "Admin only" });
  c.set("adminKey", key);
  await next();
});
app.use("/async-auth/*", async (c, next) => {
  const sid = getCookie(c, "sid");
  if (!sid) return c.json({ error: "No session" }, 401);
  const user = await verifySession(sid);
  if (!user) return c.json({ error: "Invalid session" }, 401);
  c.set("user", user);
  await next();
});
app.use(
  "/custom-sec/*",
  secureHeaders({
    xFrameOptions: false,
    referrerPolicy: "strict-origin-when-cross-origin",
    contentSecurityPolicy: {
      defaultSrc: ["'self'"],
    },
  }),
);

app.get("/fused", (c) => c.json({ fused: true }));
app.get("/api/ping", (c) => c.json({ pong: true }));
app.get("/cors-multi/data", (c) => c.json({ multi: true }));
app.get("/etag/hello", (c) => c.text("etag-body"));
app.get("/secure/data", (c) => c.json({ ok: true }));
app.get("/basic/secret", (c) => c.json({ vault: true }));
app.get("/req-id/echo", (c) => c.json({ id: c.get("requestId"), v: c.var.requestId }));
app.get("/ctx/info", (c) => c.json({ tenant: c.get("tenant"), role: c.var.role }));
app.get("/ctx/admin/info", (c) =>
  c.json({ tenant: c.var.tenant, role: c.get("role"), session: c.var.session }),
);
app.get("/guard/admin/stats", (c) =>
  c.json({ apiKey: c.get("apiKey"), adminKey: c.var.adminKey }),
);
app.get("/async-auth/me", (c) => c.json({ user: c.get("user") }));
app.get("/custom-sec/info", (c) => c.json({ secured: true }));
app.post("/async-items/:id", async (c) => {
  const { name } = await c.req.json();
  if (!name) return c.json({ error: "missing" }, 400);
  return c.json({ id: c.req.param("id"), name }, 201);
});

export default app;
