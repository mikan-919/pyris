import { Hono } from "pyris";

const app = new Hono();

app.get("/", (c) => c.text("Hello from Pyris!"));

app.get("/users/:id", (c) => {
  const id = c.param("id");
  return c.json({ id });
});

export default app;
