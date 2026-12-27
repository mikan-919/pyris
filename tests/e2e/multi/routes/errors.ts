import { Hono } from "hono";

const SUB_ERROR_LABEL = "errors-sub";

export const deepErrorsApp = new Hono();
deepErrorsApp.onError((err, c) => {
  if (err.message === "escalate-to-sub") {
    throw new Error(`from-deep:${err.message}`);
  }
  return c.json({ caughtBy: "deep", msg: err.message, path: c.req.path }, 503);
});
deepErrorsApp.get("/boom", () => {
  throw new Error("deep-boom");
});
deepErrorsApp.get("/escalate", () => {
  throw new Error("escalate-to-sub");
});

const errorsApp = new Hono();
errorsApp.onError((err, c) => {
  if (err.message === "escalate-to-root") {
    throw new Error(`from-sub:${err.message}`);
  }
  c.header("x-sub-error", SUB_ERROR_LABEL);
  return c.json({ caughtBy: SUB_ERROR_LABEL, msg: err.message, path: c.req.path }, 502);
});

errorsApp.use("*", async (c, next) => {
  if (c.req.header("x-sub-pre-throw") === "1") {
    throw new Error("sub-mw-pre-boom");
  }
  c.header("x-sub-pre", "1");
  await next();
  if (c.req.header("x-sub-post-throw") === "1") {
    throw new Error("sub-mw-post-boom");
  }
  c.header("x-sub-post", String(c.res.status));
});

errorsApp.get("/ok", (c) => c.json({ ok: true }));
errorsApp.get("/boom", () => {
  throw new Error("sub-sync-boom");
});
errorsApp.get("/async-boom", async () => {
  await Promise.resolve();
  throw new Error("sub-async-boom");
});
errorsApp.get("/escalate", () => {
  throw new Error("escalate-to-root");
});
errorsApp.route("/deep", deepErrorsApp);

export default errorsApp;
