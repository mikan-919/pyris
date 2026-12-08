import { Hono } from "hono";
import api from "./routes/api";

const app = new Hono({ strict: false });

app.route("/api", api);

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
