import { zValidator } from "@hono/zod-validator";
import { Hono } from "hono";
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
