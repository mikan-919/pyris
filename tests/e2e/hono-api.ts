import { Hono } from "hono";
import { validator } from "hono/validator";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";

const app = new Hono();

app.post(
  "/validated",
  validator("json", (value, c) => {
    const body = value as Record<string, unknown>;
    if (typeof body.title !== "string" || body.title.length === 0) {
      return c.json({ error: "title required" }, 400);
    }
    return { title: body.title.trim() };
  }),
  (c) => {
    const data = c.req.valid("json");
    return c.json({ saved: data.title }, 201);
  },
);

app.get("/cookie/set", (c) => {
  setCookie(c, "session", "abc123", { httpOnly: true, path: "/" });
  return c.text("set");
});

app.get("/cookie/read", (c) => {
  return c.json({ session: getCookie(c, "session") ?? null });
});

app.get("/cookie/delete", (c) => {
  deleteCookie(c, "session", { path: "/" });
  return c.text("deleted");
});

app.post("/form", async (c) => {
  const body = await c.req.parseBody();
  return c.json({ user: body.user, role: body.role });
});

app.get("/greet/:name", (c) => {
  return c.text(`hi ${c.req.param("name")}`);
});

app.get("/files/:name.:ext", (c) => {
  return c.json({ name: c.req.param("name"), ext: c.req.param("ext") });
});

app.get("/items/item-:id{[0-9]+}", (c) => {
  return c.json({ itemId: Number(c.req.param("id")) });
});

export default app;
