/** @jsxImportSource hono/jsx */
import { Hono } from "hono";
import { createContext, useContext } from "hono/jsx";
import { Suspense, renderToReadableStream } from "hono/jsx/streaming";
import { jwk } from "hono/jwk";
import { csrf } from "hono/csrf";
import { cors } from "hono/cors";
import { serveStatic } from "hono/serve-static";

// --- 1. hono/jsx createContext / useContext + nested Providers + async consumer ---
const ThemeContext = createContext<{ mode: string; accent: string }>({
  mode: "light",
  accent: "blue",
});
const LocaleContext = createContext<string>("en");

const SyncThemeBadge = ({ label }: { label: string }) => {
  const theme = useContext(ThemeContext);
  const locale = useContext(LocaleContext);
  return (
    <span class="badge" data-mode={theme.mode} data-accent={theme.accent} data-locale={locale}>
      {label}:{theme.mode}/{theme.accent}/{locale}
    </span>
  );
};

const AsyncContextCard = async ({ delayMs, name }: { delayMs: number; name: string }) => {
  const beforeTheme = useContext(ThemeContext);
  await new Promise((r) => setTimeout(r, delayMs));
  const afterTheme = useContext(ThemeContext);
  const locale = useContext(LocaleContext);
  return (
    <div class="async-ctx">
      {name}:{beforeTheme.mode}{"->"}{afterTheme.mode}@{locale}
    </div>
  );
};

// --- 2. Suspense + nested Suspense + renderToReadableStream ---
const DelayedBlock = async ({ ms, text }: { ms: number; text: string }) => {
  await new Promise((r) => setTimeout(r, ms));
  const theme = useContext(ThemeContext);
  return (
    <p class="resolved" data-theme={theme.mode}>
      {text}
    </p>
  );
};

const SuspenseShowcase = ({ fastText, slowText }: { fastText: string; slowText: string }) => (
  <ThemeContext.Provider value={{ mode: "dark", accent: "amber" }}>
    <div id="root">
      <header>Shell</header>
      <Suspense fallback={<div class="fb-outer">Loading outer...</div>}>
        <DelayedBlock ms={12} text={fastText} />
        <Suspense fallback={<span class="fb-inner">Loading inner...</span>}>
          <DelayedBlock ms={25} text={slowText} />
        </Suspense>
      </Suspense>
    </div>
  </ThemeContext.Provider>
);

// --- 3. Dynamic JWK registry populated by test ---
export const dynamicJwkStore: Record<string, unknown>[] = [];

// --- 4. In-memory Web Standards static asset store for hono/serve-static ---
export const staticTrace: { found: string[]; notFound: string[] } = {
  found: [],
  notFound: [],
};

const encoder = new TextEncoder();
const VIRTUAL_FS = new Map<string, Uint8Array | string>([
  ["public/index.html", "<!doctype html><h1>Home Index</h1>"],
  ["public/docs/index.html", "<!doctype html><h2>Docs Index</h2>"],
  ["public/app.js", 'console.log("plain-js");'],
  ["public/app.js.gz", "GZ_PRECOMPRESSED_PAYLOAD"],
  ["public/app.js.br", "BR_PRECOMPRESSED_PAYLOAD"],
  ["public/engine.wasm", new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])],
  ["public/logo.png", new Uint8Array([0x89, 0x50, 0x4e, 0x47])],
  ["public/logo.png.br", "SHOULD_NOT_USE_FOR_NON_COMPRESSIBLE_PNG"],
]);
const VIRTUAL_DIRS = new Set<string>(["public", "public/docs"]);

const app = new Hono();

// JSX Context routes
app.get("/jsx-ctx/default", (c) => c.html(<SyncThemeBadge label="def" />));

app.get("/jsx-ctx/nested/:locale", (c) => {
  const locale = c.req.param("locale");
  return c.html(
    <LocaleContext value={locale}>
      <ThemeContext.Provider value={{ mode: "dark", accent: "emerald" }}>
        <section>
          <SyncThemeBadge label="outer" />
          <ThemeContext.Provider value={{ mode: "solarized", accent: "cyan" }}>
            <SyncThemeBadge label="inner" />
            <AsyncContextCard delayMs={5} name="card" />
          </ThemeContext.Provider>
          <SyncThemeBadge label="restored" />
        </section>
      </ThemeContext.Provider>
    </LocaleContext>,
  );
});

// Non-streaming c.html(<Suspense>...) (exercises Stringify phase callback resolution)
app.get("/jsx-suspense/html", (c) =>
  c.html(<SuspenseShowcase fastText="OuterReady" slowText="InnerReady" />, {
    status: 200,
    headers: { "X-Rendered-By": "suspense-html" },
  }),
);

// Streaming renderToReadableStream + c.body(stream, { headers: ... })
app.get("/jsx-suspense/stream", (c) => {
  const stream = renderToReadableStream(
    <SuspenseShowcase fastText="StreamOuter" slowText="StreamInner" />,
  );
  return c.body(stream, {
    headers: {
      "Content-Type": "text/html; charset=UTF-8",
      "X-Stream-Mode": "chunked",
    },
  });
});

// Dynamic `keys: async (c) => ...` JWK verification (RS256 + ES256)
app.use(
  "/jwk-dyn/*",
  jwk({
    keys: async (c) => {
      const tenant = c.req.header("x-tenant") ?? "default";
      if (tenant === "empty") return [];
      return dynamicJwkStore as never;
    },
    alg: ["RS256", "ES256"],
    realm: "pyris-dyn-jwk",
  }),
);
app.get("/jwk-dyn/claims", (c) => {
  const payload = c.get("jwtPayload") as Record<string, unknown>;
  return c.json({ sub: payload.sub, algTag: payload.algTag });
});

// Dynamic function `origin` & `secFetchSite` CSRF protection
app.use(
  "/csrf-fn/*",
  csrf({
    origin: async (origin, c) => {
      await Promise.resolve();
      const allowedTenant = c.req.header("x-csrf-tenant") ?? "app";
      return origin === `https://${allowedTenant}.trusted.example`;
    },
    secFetchSite: (sfs, c) => sfs === "same-origin" && c.req.header("x-allow-sfs") === "1",
  }),
);
app.post("/csrf-fn/action", async (c) => {
  const text = await c.req.text();
  return c.json({ accepted: true, len: text.length });
});
app.get("/csrf-fn/action", (c) => c.json({ safeGet: true }));

// Dynamic function `origin` CORS (OPTIONS preflight + actual POST/GET)
app.use(
  "/cors-fn/*",
  cors({
    origin: (origin, c) => {
      if (!origin) return null;
      if (origin.endsWith(".trusted.example")) return origin;
      if (c.req.header("x-fallback-origin") === "1") return "https://fallback.trusted.example";
      return null;
    },
    allowMethods: ["GET", "POST", "PUT"],
    allowHeaders: ["Content-Type", "X-Custom-Token"],
    exposeHeaders: ["X-Rate-Remaining"],
    maxAge: 600,
    credentials: true,
  }),
);
app.post("/cors-fn/echo", async (c) => {
  c.header("X-Rate-Remaining", "49");
  const body = await c.req.json();
  return c.json({ echoed: body });
});

// Pure Web Standards `hono/serve-static` edge cases
app.use(
  "/static/*",
  serveStatic({
    root: "public",
    mimes: {
      wasm: "application/wasm",
    },
    precompressed: true,
    rewriteRequestPath: (p) => p.replace(/^\/static/, ""),
    isDir: async (p) => VIRTUAL_DIRS.has(p.replace(/\/+$/, "")),
    onFound: (p, c) => {
      staticTrace.found.push(p);
      c.header("X-Static-Hit", p);
    },
    onNotFound: (p) => {
      staticTrace.notFound.push(p);
    },
    getContent: async (p) => {
      if (p === "public/range.bin") {
        const h = new Headers({
          "content-type": "application/octet-stream",
          "content-range": "bytes 0-3/8",
        });
        h.append("set-cookie", "dl_a=1; Path=/");
        h.append("set-cookie", "dl_b=2; Path=/");
        return new Response(encoder.encode("PART"), {
          status: 206,
          statusText: "Partial Content",
          headers: h,
        });
      }
      const entry = VIRTUAL_FS.get(p);
      if (entry === undefined) return null;
      return typeof entry === "string" ? encoder.encode(entry) : entry;
    },
  }),
);
app.post("/static/app.js", (c) => c.json({ postFallthrough: true }, 201));

export default app;
