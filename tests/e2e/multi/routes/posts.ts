import { Hono } from "hono";

// Same local symbol names as `users.ts`
const TAG = "posts";
function format(id: string): string {
  return `${TAG}#${id}`;
}

export const postsApp = new Hono();

postsApp.get("/", (c) => c.json({ scope: TAG, count: 2 }));
postsApp.get("/:id", (c) => c.text(format(c.req.param("id")!)));
