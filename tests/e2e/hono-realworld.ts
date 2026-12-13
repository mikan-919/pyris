import { zValidator } from "@hono/zod-validator";
import { Hono } from "hono";
import { csrf } from "hono/csrf";
import { createBunWebSocket, serveStatic } from "@hono/bun";
import { z } from "zod";

const { upgradeWebSocket, websocket } = createBunWebSocket();

export { websocket };

const app = new Hono();

const createUserSchema = z.object({
  name: z.string().min(2),
  age: z.number().int().min(0),
});

const searchSchema = z.object({
  q: z.string().min(1),
});

// 1. @hono/zod-validator (JSON body + Query)
app.post("/zod/users", zValidator("json", createUserSchema), (c) => {
  const data = c.req.valid("json");
  return c.json({ created: true, user: data }, 201);
});

app.get("/zod/search", zValidator("query", searchSchema), (c) => {
  const { q } = c.req.valid("query");
  return c.json({ query: q });
});

// Round 21: @hono/zod-validator header & cookie targets + hono/csrf AOT fusion
const headerSchema = z.object({ "x-client": z.string().min(2) });
const cookieSchema = z.object({ token: z.string().min(3) });

app.get("/zod/header", zValidator("header", headerSchema), (c) => {
  const hdr = c.req.valid("header");
  return c.json({ client: hdr["x-client"] });
});

app.get("/zod/cookie", zValidator("cookie", cookieSchema), (c) => {
  const ck = c.req.valid("cookie");
  return c.json({ token: ck.token });
});

app.use("/csrf/*", csrf({ origin: ["https://trusted.example"] }));
app.get("/csrf/ping", (c) => c.text("pong"));
app.post("/csrf/submit", (c) => c.json({ accepted: true }));

// 2. hono/bun serveStatic
app.use(
  "/assets/*",
  serveStatic({
    root: "./tests/e2e",
    rewriteRequestPath: (p) => p.replace(/^\/assets/, "/static"),
  }),
);

// 3. hono/bun WebSocket (upgradeWebSocket)
app.get(
  "/ws",
  upgradeWebSocket(() => ({
    onMessage(evt, ws) {
      ws.send(`echo:${evt.data}`);
    },
  })),
);

export default app;
