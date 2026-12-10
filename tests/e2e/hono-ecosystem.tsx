import { Hono } from "hono";
import { jsxRenderer } from "hono/jsx-renderer";
import { streamSSE, streamText } from "hono/streaming";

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
    jsxRenderer(({ children }) => (
      <html>
        <body>{children}</body>
      </html>
    )),
  )
  .get("/ssr/home", (c) => {
    return c.render(<h2>SSR Home</h2>);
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
