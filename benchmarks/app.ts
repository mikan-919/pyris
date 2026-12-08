import { Hono } from "hono";

const app = new Hono();

// Scoped middleware on /api/*
app.use("/api/*", async (c, next) => {
  await next();
  c.header("x-runtime", "bench");
});

// Static routes (zero middleware)
app.get("/", (c) => c.text("ok"));
app.get("/health", (c) => c.text("healthy"));
app.get("/about", (c) => c.text("about"));
app.get("/pricing", (c) => c.text("pricing"));
app.get("/docs", (c) => c.text("docs"));
app.get("/blog", (c) => c.text("blog"));
app.get("/contact", (c) => c.text("contact"));
app.get("/status", (c) => c.json({ ok: true }));

// Static routes (with /api/* middleware)
app.get("/api/v1/health", (c) => c.json({ status: "ok" }));
app.get("/api/v1/version", (c) => c.json({ version: "1.0.0" }));
app.get("/api/v1/users", (c) => c.json({ users: [] }));
app.get("/api/v1/posts", (c) => c.json({ posts: [] }));
app.get("/api/v1/comments", (c) => c.json({ comments: [] }));

// Dynamic single param
app.get("/users/:id", (c) => c.text(c.req.param("id")!));
app.post("/users/:id", (c) => c.text(c.req.param("id")!));
app.delete("/users/:id", (c) => c.text(c.req.param("id")!));

// Dynamic nested params
app.get("/orgs/:org/repos/:repo/issues/:num", (c) => {
  return c.json({
    org: c.req.param("org"),
    repo: c.req.param("repo"),
    num: c.req.param("num"),
  });
});

// Regex constrained param
app.get("/posts/:id{[0-9]+}", (c) => c.text(c.req.param("id")!));

// Optional param
app.get("/animals/:type?", (c) => c.text(c.req.param("type") ?? "all"));

// Wildcard
app.get("/static/*", (c) => c.text(c.req.path));

export default app;
