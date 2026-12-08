import { Hono } from "hono";

// Intentionally shares the exact same helper names (`TAG`, `format`) as `posts.ts`
// to verify lexical scope isolation across compiled sub-apps.
const TAG = "users";
function format(id: string): string {
  return `${TAG}:${id}`;
}

const users = new Hono();

users.use("*", async (c, next) => {
  await next();
  c.header("x-scope", TAG);
});

users.get("/", (c) => c.json({ scope: TAG, items: ["alice", "bob"] }));
users.get("/:id", (c) => c.text(format(c.req.param("id")!)));

export default users;
