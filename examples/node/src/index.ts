import { Hono } from "hono";

const app = new Hono();

app.get("/", (c) => c.text("Hello from Pyris on Node.js!"));
app.get("/api/health", (c) => c.json({ ok: true, runtime: "node" }));

export default app;
