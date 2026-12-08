import { Hono } from "hono";

type Bindings = {
  APP_ENV: string;
};

const app = new Hono<{ Bindings: Bindings }>();

app.get("/", (c) => c.text("Hello from Pyris on Cloudflare Workers!"));

app.get("/env", (c) => {
  return c.json({ env: c.env.APP_ENV ?? "unknown" });
});

app.get("/users/:id", (c) => {
  return c.json({ id: c.req.param("id") });
});

export default app;
