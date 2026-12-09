import { Hono } from "hono";
import { compress } from "hono/compress";
import { jwt } from "hono/jwt";
import { logger } from "hono/logger";
import { timeout } from "hono/timeout";
import { endTime, startTime, timing } from "hono/timing";

export const logs: string[] = [];

const app = new Hono();

app.use(
  "/logged/*",
  logger((msg) => {
    logs.push(msg);
  }),
);
app.get("/logged/ping", (c) => c.text("pong"));

app.use("/timed/*", timing());
app.get("/timed/work", (c) => {
  startTime(c, "db");
  endTime(c, "db");
  return c.text("done");
});

app.use("/slow/*", timeout(25));
app.get("/slow/fast", (c) => c.text("quick"));
app.get("/slow/hang", async (c) => {
  await new Promise((r) => setTimeout(r, 80));
  return c.text("too late");
});

app.use("/jwt/*", jwt({ secret: "pyris-super-secret", alg: "HS256" }));
app.get("/jwt/me", (c) => {
  const payload = c.get("jwtPayload");
  return c.json({ sub: payload.sub });
});

app.get("/meta/static", (c) =>
  c.json({
    routePath: c.req.routePath,
    matchedCount: c.req.matchedRoutes.length,
  }),
);

app.get("/meta/orgs/:org/repos/:repo", (c) =>
  c.json({
    routePath: c.req.routePath,
    org: c.req.param("org"),
    repo: c.req.param("repo"),
  }),
);

// Constant JSON literal — pre-serialized at compile time (zero JSON.stringify at runtime)
app.get("/const-json", (c) => c.json({ ok: true, items: [1, 2, 3] }));

// AOT Middleware-to-Response Fusion (static header mw + constant JSON)
app.use("/fused/*", async (c, next) => {
  await next();
  c.header("x-fused", "pyris");
});
app.get("/fused/info", (c) => c.json({ fused: true }));

// app.mount() — external Fetch handler with prefix stripping
const legacyFetch = (req: Request) => {
  const url = new URL(req.url);
  return new Response(`legacy:${req.method}:${url.pathname}${url.search}`);
};
app.mount("/legacy", legacyFetch);

// Official hono/compress middleware
app.use("/compressed/*", compress());
app.get("/compressed/big", (c) => c.json({ payload: "hello-pyris-".repeat(200) }));

export default app;
