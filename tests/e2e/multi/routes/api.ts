import { Hono } from "hono";
import users from "./users";
import { postsApp as posts } from "./posts";
import { commentsRouter, healthRouter, tagsApp } from "./barrel";

const api = new Hono();

api.use("*", async (c, next) => {
  c.set("layer", "api");
  await next();
  c.header("x-api", "v1");
});

api.route("/users", users);
api.route("/posts", posts);
api.route("/comments", commentsRouter);
api.route("/tags", tagsApp);
api.route("/health", healthRouter);

export default api;
