import { Hono } from "hono";
import users from "./users";
import { postsApp as posts } from "./posts";

const api = new Hono();

api.use("*", async (c, next) => {
  c.set("layer", "api");
  await next();
  c.header("x-api", "v1");
});

api.route("/users", users);
api.route("/posts", posts);

export default api;
