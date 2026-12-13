import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { cors } from "hono/cors";
import { requestId } from "hono/request-id";
import { csrf } from "hono/csrf";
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
    credentials: true,
    maxAge: 600,
  }),
);

app.use("/trace/*", requestId({ limitLength: 36 }));
app.use("/trace/*", async (c, next) => {
  c.set("tenant", c.req.header("x-tenant") ?? "public");
  await next();
});

app.use("/guard/*", async (c, next) => {
  const key = c.req.header("x-api-key");
  if (key !== "secret-key") return c.json({ error: "Unauthorized" }, 401);
  c.set("apiKey", key);
  await next();
});
app.use("/guard/admin/*", async (c, next) => {
  const role = c.req.header("x-role");
  if (role !== "admin") throw new HTTPException(403, { message: "Forbidden" });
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

app.use("/csrf/*", csrf({ origin: "https://example.com" }));

app.get("/api/ping", (c) => c.json({ pong: true }));
app.get("/trace/info", (c) => c.json({ id: c.get("requestId"), tenant: c.var.tenant }));
app.get("/guard/admin/stats", (c) => c.json({ ok: true, key: c.get("apiKey") }));
app.get("/async-auth/me", (c) => c.json({ user: c.get("user") }));
app.post("/csrf/action", (c) => c.json({ submitted: true }));

export default app;
