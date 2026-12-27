import { createFactory, createMiddleware } from "hono/factory";
import { defineHandler, defineMiddleware } from "hono/handler";

export const importedAuthMw = createMiddleware(async (c, next) => {
  const token = c.req.header("x-imported-token");
  if (token !== "secret-ok") {
    return c.text("Imported Unauthorized", 401);
  }
  c.set("importedUser" as never, "mikan" as never);
  await next();
});

export const importedTraceMw = defineMiddleware(async (c, next) => {
  await next();
  c.header("x-imported-mw", "zero-ctx");
});

export const importedDefineHandler = defineHandler(importedAuthMw, (c) => ({
  via: "imported-define-handler",
  user: (c as any).get("importedUser"),
}));

export const sharedFactory = createFactory({
  defaultAppOptions: { strict: false },
  initApp(app) {
    app.use("*", async (c, next) => {
      c.header("x-shared-factory", "active");
      await next();
    });
  },
});

export const importedHandlers = sharedFactory.createHandlers(importedTraceMw, (c) =>
  c.json({
    via: "imported-create-handlers",
    trace: (c as any).get("traceTag") ?? "none",
  })
);
