import { Hono } from "hono";

type KVNamespaceLike = {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
};

type AnalyticsLike = {
  track(event: string): Promise<void>;
};

type Bindings = {
  APP_ENV: string;
  KV: KVNamespaceLike;
  ANALYTICS: AnalyticsLike;
};

const app = new Hono<{ Bindings: Bindings }>();

app.get("/", (c) => c.text("Hello from Pyris on Cloudflare Workers!"));

app.get("/env", (c) => {
  return c.json({ env: c.env.APP_ENV ?? "unknown" });
});

app.get("/kv/:key", async (c) => {
  const key = c.req.param("key");
  const value = await c.env.KV.get(key);
  if (value === null) return c.json({ error: "not_found" }, 404);
  return c.json({ key, value });
});

app.put("/kv/:key", async (c) => {
  const key = c.req.param("key");
  const value = await c.req.text();
  await c.env.KV.put(key, value);
  return c.json({ ok: true, key }, 201);
});

app.post("/bg", async (c) => {
  const event = await c.req.text();
  c.executionCtx.waitUntil(c.env.ANALYTICS.track(event));
  return c.json({ accepted: true }, 202);
});

app.get("/users/:id", (c) => {
  return c.json({ id: c.req.param("id") });
});

export default app;
