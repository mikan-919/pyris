import { Hono } from "hono";

const TAG = "comments";
function format(id: string): string {
  return `${TAG}/${id}`;
}

export const commentsApp = new Hono()
  .use("*", async (c, next) => {
    await next();
    c.header("x-scope", TAG);
  })
  .get("/", (c) => c.json({ scope: TAG, total: 3 }))
  .get("/:cid", (c) => c.text(format(c.req.param("cid")!)));

export const tagsApp = new Hono().get("/", (c) =>
  c.json({ scope: "tags", list: ["aot", "hono"] })
);

const healthLeaf = new Hono().get("/ping", (c) => c.json({ pong: true }));
export default healthLeaf;
