import { Hono } from "hono";

type ItemPayload = {
  name: string;
};

const sub = new Hono();
sub
  .get("/", (c) => c.json({ list: ["a", "b"] }))
  .get("/:id", (c) => c.json({ subId: c.req.param("id") }));

const app = new Hono();

app.use("*", async (c, next) => {
  c.set("trace", "t-123");
  await next();
  c.header("X-Powered-By", "Pyris");
});

app.use("/admin/*", async (c, next) => {
  if (c.req.header("x-admin") !== "secret") {
    return c.text("Forbidden", 403);
  }
  await next();
});

app.get("/", (c) => c.text("Hello Pyris!"));

app.post("/echo", async (c) => {
  const body = (await c.req.json()) as ItemPayload;
  c.status(201);
  return c.json({ received: body.name, trace: c.get("trace") });
});

app.get("/search", (c) => {
  return c.json({ q: c.req.query("q"), tag: c.req.query("tag") });
});

app.get("/posts/:id{[0-9]+}", (c) => {
  return c.json({ postId: Number(c.req.param("id")) });
});

app.get("/animals/:type?", (c) => {
  return c.json({ type: c.req.param("type") ?? "all" });
});

app.get("/files/*", (c) => {
  return c.text(`file:${c.req.path}`);
});

app.get("/admin/dashboard", (c) => c.text("secret-dashboard"));

app.get("/boom", () => {
  throw new Error("kaboom");
});

app.get("/old", (c) => c.redirect("/new", 301));

const api = app.basePath("/api");
api.route("/items", sub);

app.notFound((c) => c.json({ error: "not_found", path: c.req.path }, 404));

app.onError((err, c) => {
  return c.json({ error: err.message }, 500);
});

export default app;
