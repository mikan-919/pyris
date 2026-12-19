/** @jsxImportSource hono/jsx */
import { Hono } from "hono";
import { timing } from "hono/timing";
import { prettyJSON } from "hono/pretty-json";
import { logger } from "hono/logger";
import { etag } from "hono/etag";
import { compress } from "hono/compress";
import { jwk } from "hono/jwk";
import { setCookie } from "hono/cookie";
import { raw } from "hono/html";

export const ES256_PUBLIC_JWK = {
  kid: "pyris-es256-1",
  alg: "ES256",
  kty: "EC",
  crv: "P-256",
  x: "qWlHInVb_VMijo_ajnZT0dDoFSFOWyyqmz2L4y7ZRgc",
  y: "yk8PGjEpw0Tzlx9WDhHOlReQy95mqvHZ3q1ZfF8oPfc",
  ext: true,
  key_ops: ["verify"],
};

export const capturedLogs: string[] = [];
const recordLog = (line: string, ...rest: string[]) => {
  // Strip ANSI escape codes and volatile elapsed durations (`12ms`, `345µs`, `1.2s`) for deterministic parity checks
  const rawLine = [line, ...rest].join(" ");
  const clean = rawLine
    .replace(/\x1b\[[0-9;]*m/g, "")
    .replace(/\s+\d+(?:\.\d+)?(?:ms|µs|us|ns|s)\b/g, " <dur>");
  capturedLogs.push(clean);
};

const UNTRUSTED_XSS_OBJ = {
  toString() {
    return '<script>alert("xss")</script>';
  },
};

// 4-level deeply nested async + sync JSX component hierarchy (tests depth > 6 AOT recursion & raw/XSS escaping)
const Level4Leaf = async ({ code }: { code: string }) => {
  const tag = await Promise.resolve(code.toUpperCase());
  return (
    <div class="l4" data-tag={tag}>
      <span class="obj">{UNTRUSTED_XSS_OBJ}</span>
      <span class="xss">{'<script>alert("xss")</script>'}</span>
      {raw(`<!--trusted:${tag}-->`)}
    </div>
  );
};

const Level3Card = async ({ title, code }: { title: string; code: string }) => {
  const prefix = await Promise.resolve("L3");
  return (
    <section class="l3">
      <h3>
        {prefix}:{title}
      </h3>
      <Level4Leaf code={code} />
    </section>
  );
};

const Level2Frame = ({ heading, code }: { heading: string; code: string }) => (
  <article class="l2">
    <h2>{heading}</h2>
    <Level3Card title={heading} code={code} />
  </article>
);

const Level1Shell = async ({ slug }: { slug: string }) => {
  const resolvedSlug = await Promise.resolve(slug);
  return (
    <main class="l1" data-slug={resolvedSlug}>
      <Level2Frame heading={`Item-${resolvedSlug}`} code={resolvedSlug} />
    </main>
  );
};

type Vars = {
  abGroup: string;
  stepTrace: string;
  itemBadge: string;
};

const app = new Hono<{ Variables: Vars }>();

// 1. Post-response middleware combinations (both registration orders!)
app.use("/mw/tp/*", timing());
app.use("/mw/tp/*", prettyJSON());
app.get("/mw/tp/data", (c) =>
  c.json({
    order: "timing-then-pretty",
    filter: c.req.query("filter") ?? "all",
    nested: { count: 2 },
  }),
);

app.use("/mw/pt/*", prettyJSON({ space: 4 }));
app.use("/mw/pt/*", timing());
app.get("/mw/pt/data", (c) => c.json({ order: "pretty-then-timing", ok: true }));

app.use("/mw/le/*", logger(recordLog));
app.use("/mw/le/*", etag());
app.get("/mw/le/doc", (c) => c.json({ order: "logger-then-etag", v: 1 }));

app.use("/mw/el/*", etag());
app.use("/mw/el/*", logger(recordLog));
app.get("/mw/el/doc", (c) => c.json({ order: "etag-then-logger", v: 1 }));

app.use("/mw/te/*", timing());
app.use("/mw/te/*", etag());
app.get("/mw/te/resource", (c) => {
  setCookie(c, "edge_seen", "1", { path: "/", httpOnly: true });
  return c.json({ order: "timing-then-etag", id: 99 });
});

app.use("/mw/et/*", etag());
app.use("/mw/et/*", timing());
app.get("/mw/et/resource", (c) => c.json({ order: "etag-then-timing", id: 99 }));

app.use("/mw/pe/*", prettyJSON());
app.use("/mw/pe/*", etag());
app.get("/mw/pe/json", (c) => c.json({ a: 1, b: [2, 3] }));

app.use("/mw/ep/*", etag());
app.use("/mw/ep/*", prettyJSON());
app.get("/mw/ep/json", (c) => c.json({ a: 1, b: [2, 3] }));

app.use("/mw/ce/*", compress());
app.use("/mw/ce/*", etag());
app.get("/mw/ce/blob", (c) =>
  c.json({ payload: "pyris-zero-context-compress-etag-".repeat(60) }),
);

app.use("/mw/ec/*", etag());
app.use("/mw/ec/*", compress());
app.get("/mw/ec/blob", (c) =>
  c.json({ payload: "pyris-zero-context-etag-compress-".repeat(60) }),
);

app.use("/mw/lte/*", logger(recordLog));
app.use("/mw/lte/*", timing());
app.use("/mw/lte/*", etag());
app.get("/mw/lte/triple", (c) => c.json({ triple: true, tag: c.req.query("tag") ?? "v1" }));

// 2. Same-path `next()` fallthrough routes (static + 3-handler + dynamic pattern)
app.get("/fallthrough/ab", async (c, next) => {
  const forced = c.req.query("force");
  c.set("abGroup", forced === "A" ? "variant-A" : "variant-B");
  c.header("x-ab-pre", "1");
  await next();
});
app.get("/fallthrough/ab", (c) => c.json({ group: c.get("abGroup") }));

app.get("/fallthrough/chain", async (c, next) => {
  c.set("stepTrace", "s1");
  c.header("x-step-1", "ok");
  await next();
});
app.get("/fallthrough/chain", (c) =>
  c.json({ trace: c.get("stepTrace") + "->s2", done: true }),
);
app.get("/fallthrough/chain", (c) => c.json({ unreachable: true }, 500));

app.get("/fallthrough/items/:id", async (c, next) => {
  const id = c.req.param("id");
  c.set("itemBadge", `badge:${id}`);
  c.header("x-item-mw", id);
  await next();
});
app.get("/fallthrough/items/:id", (c) =>
  c.json({
    id: c.req.param("id"),
    badge: c.get("itemBadge"),
    q: c.req.query("mode") ?? "std",
  }),
);

// 3. 4-level deeply nested async JSX + raw() + untrusted object child escaping
app.get("/jsx/deep/:slug", (c) => c.html(<Level1Shell slug={c.req.param("slug")} />));

// 4. Static Zero-Context `hono/jwk` (ES256, uppercase `typ: "JWT"`, cookie fallback, allow_anon)
app.use(
  "/jwk-zero/strict/*",
  jwk({
    keys: [ES256_PUBLIC_JWK],
    alg: ["ES256"],
    cookie: "id_token",
    realm: "pyris-zero",
    verification: {
      iss: "https://auth.pyris.dev",
      aud: "pyris-api",
      typ: "JWT",
    },
  }),
);
app.get("/jwk-zero/strict/me", (c) => {
  const payload = c.get("jwtPayload") as { sub?: string; role?: string } | undefined;
  return c.json({ sub: payload?.sub ?? null, role: payload?.role ?? null });
});

app.use(
  "/jwk-zero/anon/*",
  jwk({
    keys: [ES256_PUBLIC_JWK],
    alg: ["ES256"],
    allow_anon: true,
  }),
);
app.get("/jwk-zero/anon/feed", (c) => {
  const payload = c.get("jwtPayload") as { sub?: string } | undefined;
  return c.json({ viewer: payload?.sub ?? "guest" });
});

export default app;
