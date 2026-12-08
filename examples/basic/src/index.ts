import { Hono } from "homura";

const app = new Hono();

app.get("/", (c) => c.text("Hello from Homura!"));

app.get("/users/:id", (c) => {
  const id = c.param("id");
  return c.json({ id });
});

export default app;
