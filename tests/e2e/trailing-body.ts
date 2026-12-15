import { Hono } from "hono";
import { trimTrailingSlash, appendTrailingSlash } from "hono/trailing-slash";
import { bodyLimit } from "hono/body-limit";

const app = new Hono();

app.use("*", trimTrailingSlash());
app.use("/docs/*", appendTrailingSlash({ alwaysRedirect: true }));
app.use("/upload/*", bodyLimit({ maxSize: 32 }));

app.get("/", (c) => c.text("root"));
app.get("/items", (c) => c.json({ items: [1, 2, 3] }));
app.get("/docs/guide/", (c) => c.text("guide"));
app.get("/upload/info", (c) => c.json({ max: 32 }));
app.post("/upload/echo", async (c) => {
  const txt = await c.req.text();
  return c.json({ len: txt.length, txt });
});

export default app;
