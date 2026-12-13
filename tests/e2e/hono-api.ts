import { Hono } from "hono";
import { validator } from "hono/validator";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import { HTTPException } from "hono/http-exception";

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

app.get("/guarded/:id", async (c) => {
  const token = c.req.header("x-api-key");
  if (!token) throw new HTTPException(401, { message: "Unauthorized" });
  const id = c.req.param("id");
  const valid = await Promise.resolve(id === "42" ? "found-42" : null);
  if (!valid) throw new HTTPException(404, { message: `Item ${id} not found` });
  return c.json({ token, item: valid });
});

app.get("/teapot", () => {
  throw new HTTPException(418, { message: "Teapot" });
});

app.get(
  "/v-query",
  validator("query", (q, c) => {
    if (typeof q.term !== "string" || q.term.length === 0) {
      return c.json({ error: "term required" }, 400);
    }
    return { term: q.term.trim() };
  }),
  (c) => {
    const { term } = c.req.valid("query");
    return c.json({ term });
  },
);

app.get(
  "/v-multi/:id",
  validator("param", (p) => ({ id: Number(p.id) })),
  validator("header", (h, c) => {
    const role = h["x-role"];
    if (role !== "editor") return c.text("forbidden", 403);
    return { role };
  }),
  validator("cookie", (ck) => ({ sid: ck.sid ?? "anon" })),
  (c) => {
    return c.json({
      param: c.req.valid("param"),
      header: c.req.valid("header"),
      cookie: c.req.valid("cookie"),
    });
  },
);

app.post(
  "/v-async",
  validator("json", async (value, c) => {
    const ok = await Promise.resolve(typeof value.code === "string" && value.code.startsWith("ok-"));
    if (!ok) return c.json({ error: "invalid code" }, 422);
    return { code: value.code };
  }),
  (c) => c.json(c.req.valid("json")),
);

export default app;
