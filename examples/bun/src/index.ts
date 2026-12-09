import { Hono } from "hono";

const app = new Hono();

app.use("/api/*", async (c, next) => {
  await next();
  c.header("X-Powered-By", "Pyris");
});

app.get("/", (c) => c.text("Hello from Pyris on Bun!"));
app.get("/api/health", (c) => c.json({ ok: true, runtime: "bun" }));
app.get("/api/users/:id{[0-9]+}", (c) => c.json({ id: c.req.param("id") }));

export default app;
