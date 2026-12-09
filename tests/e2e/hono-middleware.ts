import { Hono } from "hono";
import { cors } from "hono/cors";
import { etag } from "hono/etag";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";
import { bearerAuth } from "hono/bearer-auth";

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
app.use("/etag/*", etag());
app.use("/secure/*", bearerAuth({ token: "top-secret" }));

app.get("/fused", (c) => c.json({ fused: true }));
app.get("/api/ping", (c) => c.json({ pong: true }));
app.get("/etag/hello", (c) => c.text("etag-body"));
app.get("/secure/data", (c) => c.json({ ok: true }));

export default app;
