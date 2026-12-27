import { Hono } from "hono";
import api from "./routes/api";
import errorsApp from "./routes/errors";

const app = new Hono({ strict: false });

app.onError((err, c) => {
  c.header("x-root-error", "1");
  return c.json({ caughtBy: "root", msg: err.message, path: c.req.path }, 500);
});

const inlineSub = new Hono();
inlineSub.onError((err, c) => {
  if (err.message === "rethrow-root") {
    throw new Error("inline-rethrown");
  }
  return c.json({ caughtBy: "inline-sub", msg: err.message }, 502);
});
inlineSub.get("/boom", () => {
  throw new Error("inline-boom");
});
inlineSub.get("/rethrow", () => {
  throw new Error("rethrow-root");
});

app.route("/api", api);
app.route("/err-sub", errorsApp);
app.route("/inline-err", inlineSub);
app.get("/err-sub/parent-fallthrough", () => {
  throw new Error("parent-route-boom");
});

app.get("/cookies", (c) => {
  c.header("set-cookie", "a=1", { append: true });
  c.header("set-cookie", "b=2", { append: true });
  return c.text("cookies-set");
});

app.get("/tags", (c) => {
  return c.json({ tags: c.req.queries("tag") });
});

app.get("/orgs/:org/teams/:team", (c) => {
  return c.json(c.req.param());
});

app.get("/page", (c) => c.html("<h1>Pyris</h1>"));

export default app;
