import { Hono } from "hono";

const app = new Hono();

// 1. 3-layer onion ordering middleware on /onion/*
app.use("/onion/*", async (c, next) => {
  const trace: string[] = [];
  c.set("trace", trace);
  trace.push("m1-in");
  await next();
  trace.push("m1-out");
  c.header("x-trace", trace.join(","));
});
app.use("/onion/*", async (c, next) => {
  const trace = c.get("trace") as string[];
  trace.push("m2-in");
  await next();
  trace.push("m2-out");
});
app.get("/onion/test", (c) => {
  const trace = c.get("trace") as string[];
  trace.push("handler");
  return c.text("onion-ok");
});

// 2. Static vs dynamic precedence & regex vs generic param
app.get("/users/me", (c) => c.text("static-me"));
app.get("/users/:id", (c) => c.text(`param-${c.req.param("id")}`));

app.get("/books/:id{[0-9]+}", (c) => c.text(`num-${c.req.param("id")}`));
app.get("/books/:slug", (c) => c.text(`slug-${c.req.param("slug")}`));

// 3. Same-path multi-registration fallthrough via next()
app.get("/fall", async (c, next) => {
  c.set("fromFirst", "yes");
  await next();
});
app.get("/fall", (c) => c.text(`fall:${c.get("fromFirst")}`));

// 4. Middleware replacing c.res after next()
app.use("/replace/*", async (c, next) => {
  await next();
  const orig = await c.res.text();
  c.res = new Response(`wrapped:${orig}`, {
    status: 202,
    headers: { "x-replaced": "true" },
  });
});
app.get("/replace/hello", (c) => c.text("inner"));

// 5. Status, headers, empty 204, custom headers arg
app.get("/status/204", (c) => c.body(null, 204));
app.post("/status/202", (c) =>
  c.json({ accepted: true }, 202, { "x-custom": "val" }),
);

// 6. Query edge cases
app.get("/query-edge", (c) =>
  c.json({
    a: c.req.query("a"),
    missing: c.req.query("missing") ?? null,
    all: c.req.queries("k"),
  }),
);

// 7. Case-insensitive request headers & text body
app.post("/headers-echo", async (c) => {
  const body = await c.req.text();
  return c.json({
    token: c.req.header("X-Custom-Token"),
    body,
  });
});

// 8. Chained optional params
app.get("/opt/:a?/:b?", (c) =>
  c.json({
    a: c.req.param("a") ?? null,
    b: c.req.param("b") ?? null,
  }),
);

// 9. Wildcard vs exact static
app.get("/wild/exact", (c) => c.text("exact"));
app.get("/wild/*", (c) => c.text(`wild:${c.req.path}`));

// 10. Custom HTTP verb via app.on()
app.on("PURGE", "/cache/:key", (c) => c.text(`purged:${c.req.param("key")}`));

// 11. Duplicate next() call error
app.get("/double-next", async (_c, next) => {
  await next();
  await next();
});

// 12. Standard verbs PUT / PATCH / DELETE
app.put("/verbs", (c) => c.text("PUT"));
app.patch("/verbs", (c) => c.text("PATCH"));
app.delete("/verbs", (c) => c.text("DELETE"));

app.onError((err, c) => c.json({ error: err.message }, 500));

export default app;
