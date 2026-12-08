import { Hono } from "hono";

const app = new Hono();

app.use("*", async (c, next) => {
  await next();
  c.header("x-hybrid", "yes");
});

app.get("/static", (c) => c.text("from-static"));

app.all("/any", (c) => c.text(`method:${c.req.method}`));

app.on(["GET", "POST"], ["/m1", "/m2"], (c) => c.text(`${c.req.method}:${c.req.path}`));

app.get(
  "/chain",
  async (c, next) => {
    c.set("step1", "ok");
    await next();
  },
  async (c, next) => {
    c.set("step2", c.get("step1") + "+2");
    await next();
  },
  (c) => c.text(String(c.get("step2"))),
);

app.get("/async-boom", async () => {
  await Promise.resolve();
  throw new Error("async-failure");
});

app.get("/explicit-404", (c) => c.notFound());

// Dynamic registrations handled via hybrid fallback
const dynamicNames = ["alpha", "beta"];
for (const name of dynamicNames) {
  app.get("/dyn/" + name, (c) => c.text("dyn:" + name));
}
app.get("/dyn-param/" + ":id", (c) => c.text("dyn-id:" + c.req.param("id")));

app.notFound((c) => c.text("custom-404", 404));
app.onError((err, c) => c.json({ caught: err.message }, 500));

export default app;
