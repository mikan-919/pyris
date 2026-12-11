import { Hono } from "hono";
import { html, raw } from "hono/html";
import { jsxRenderer } from "hono/jsx-renderer";
import { streamSSE, streamText } from "hono/streaming";
import PageShell, { UserCard as ImportedCard } from "./jsx-components";
import { UiCard, AsyncProfile } from "./jsx-barrel";

const TAGS = [
  { name: "alpha", active: true },
  { name: "<beta>", active: false },
];

const Badge = ({ label }: { label: string }) => <span class="b">{label}</span>;

const Panel = ({ name, isAdmin }: { name: string; isAdmin: boolean }) => (
  <section style={{ backgroundColor: "#fff", padding: 8, marginTop: 0, zIndex: 3 }}>
    <h2>{name.toUpperCase()}</h2>
    {isAdmin && <Badge label="ADMIN" />}
    {isAdmin ? <p>yes</p> : <p>no</p>}
  </section>
);

const Greeting = ({ name }: { name: string }) => (
  <div class="greeting">
    <h1>Hello {name}!</h1>
  </div>
);

const AsyncCard = async ({ title }: { title: string }) => {
  await Promise.resolve();
  return <section data-async="true">{title}</section>;
};

const app = new Hono()
  // 1. hono/jsx direct SSR & async component
  .get("/jsx/hello/:name", (c) => {
    return c.html(<Greeting name={c.req.param("name")} />);
  })
  .get("/jsx/edge/:val", (c) => {
    return c.html(
      <>
        <div className="box" aria-hidden={true} data-flag={false}>
          {null}
          {false}
          {true}
          {0}
          <span>{c.req.param("val")}</span>
          <br />
          <input type="text" disabled={true} readonly={false} />
        </div>
        <em dangerouslySetInnerHTML={{ __html: "<b>raw</b>" }} />
      </>,
    );
  })
  .get("/jsx/async", (c) => {
    return c.html(<AsyncCard title="Loaded via AOT" />);
  })
  .get("/jsx/panel/:name/:role", (c) => {
    return c.html(
      <Panel
        name={c.req.param("name")}
        isAdmin={c.req.param("role") === "admin"}
      />,
    );
  })
  .get("/jsx/list", (c) => {
    return c.html(
      <ul>
        {TAGS.map((item, idx) => (
          <li data-idx={idx} class={item.active ? "on" : "off"}>
            {item.name}
          </li>
        ))}
      </ul>,
    );
  })
  .get("/html/tpl/:name", (c) => {
    return c.html(
      html`<article><h1>${c.req.param("name")}</h1><p>${c.req.param("name")}</p>${raw("<b>raw</b>")}<ul>${TAGS.map((t) => html`<li>${t.name}</li>`)}</ul></article>`,
    );
  })
  .get("/jsx/cross-file/:name", (c) => {
    return c.html(
      <PageShell title="Cross">
        <ImportedCard name={c.req.param("name")} role="pro" />
      </PageShell>,
    );
  })
  .get("/jsx/barrel/:name", (c) => {
    return c.html(<UiCard title={c.req.param("name")} tag="aot" />);
  })
  .get("/jsx/async-profile/:name", (c) => {
    return c.html(<AsyncProfile name={c.req.param("name")} />);
  })
  // 2. c.setRenderer() + c.render()
  .use("/custom/*", async (c, next) => {
    c.setRenderer((content) => {
      return c.html(`<!doctype html><main>${content}</main>`);
    });
    await next();
  })
  .get("/custom/page", (c) => {
    return c.render(<p>Custom Layout</p>);
  })
  // 3. Official hono/jsx-renderer middleware
  .use(
    "/ssr/*",
    jsxRenderer(({ children, title = "Default" }: { children?: any; title?: string }) => (
      <html>
        <head>
          <title>{title}</title>
        </head>
        <body>{children}</body>
      </html>
    )),
  )
  .get("/ssr/home", (c) => {
    return c.render(<h2>SSR Home</h2>);
  })
  .get("/ssr/titled/:title", (c) => {
    return c.render(<p>Body</p>, { title: c.req.param("title") } as any);
  })
  // 4. hono/streaming (streamText & streamSSE)
  .get("/stream/text", (c) => {
    return streamText(c, async (stream) => {
      await stream.writeln("chunk-1");
      await stream.writeln("chunk-2");
    });
  })
  .get("/stream/sse", (c) => {
    return streamSSE(c, async (stream) => {
      await stream.writeSSE({
        data: "pyris-event",
        event: "update",
        id: "42",
      });
    });
  })
  // 5. hono/client RPC routes (chained `new Hono().get(...).post(...)`)
  .get("/rpc/hello", (c) => {
    return c.json({ ok: true, framework: "pyris" });
  })
  .post("/rpc/sum", async (c) => {
    const body = (await c.req.json()) as { a: number; b: number };
    return c.json({ sum: body.a + body.b }, 201);
  });

export type AppType = typeof app;
export default app;
