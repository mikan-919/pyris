/** @jsxImportSource hono/jsx */
import { Hono } from "hono";
import { html, raw } from "hono/html";
import { jsxRenderer } from "hono/jsx-renderer";

const ITEMS = Array.from({ length: 20 }, (_, i) => ({
  id: i + 1,
  name: `Item #${i + 1}`,
  active: i % 2 === 0,
}));

const Badge = ({ label }: { label: string }) => (
  <span class="badge" data-kind="tag">
    {label}
  </span>
);

const ProfileCard = ({ name, role = "member" }: { name: string; role?: string }) => (
  <article class="card">
    <header>
      <h1>Hello, {name}!</h1>
      <Badge label={role} />
    </header>
    <p>Welcome back to Pyris SSR.</p>
    <input type="text" value={name} readonly={false} disabled={true} />
  </article>
);

const DashboardCard = ({ name, isAdmin }: { name: string; isAdmin: boolean }) => (
  <section style={{ backgroundColor: "#f8fafc", padding: 12, marginTop: 0, zIndex: 2 }}>
    <h2>{name.toUpperCase()}</h2>
    {isAdmin && <Badge label="ADMIN" />}
    {isAdmin ? <p class="ok">Full access</p> : <p class="guest">Read-only</p>}
  </section>
);

const Article = ({ id, author }: { id: string; author: string }) => (
  <main class="article" data-id={id}>
    <h2>Post #{id}</h2>
    <p>Written by {author}</p>
    <hr />
  </main>
);

const app = new Hono();

// 1. Static JSX page
app.get("/", (c) =>
  c.html(
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <title>Pyris JSX AOT</title>
      </head>
      <body>
        <main class="hero">
          <h1>Pyris SSR</h1>
          <p>Compiled ahead of time to zero-overhead HTML.</p>
        </main>
      </body>
    </html>,
  ),
);

// 2. Dynamic nested component SSR with auto-escaping
app.get("/users/:name", (c) =>
  c.html(<ProfileCard name={c.req.param("name")} role="admin" />),
);

// 3. Conditional JSX + static style folding + compound prop expression
app.get("/dashboard/:name/:role", (c) =>
  c.html(
    <DashboardCard
      name={c.req.param("name")}
      isAdmin={c.req.param("role") === "admin"}
    />,
  ),
);

// 4. List rendering (.map() AOT loop with 20 items)
app.get("/list", (c) =>
  c.html(
    <ul class="items">
      {ITEMS.map((item, idx) => (
        <li data-idx={idx} class={item.active ? "on" : "off"}>
          <strong>{item.name}</strong>
        </li>
      ))}
    </ul>,
  ),
);

// 5. Official hono/jsx-renderer middleware + c.render() AOT layout & custom props fusion
app.use(
  "/ssr/*",
  jsxRenderer(({ children, title = "SSR Layout" }: { children?: any; title?: string }) => (
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <title>{title}</title>
      </head>
      <body>
        <div id="root">{children}</div>
      </body>
    </html>
  )),
);

app.get("/ssr/home", (c) => c.render(<section><h2>SSR Home</h2></section>));

app.get("/ssr/posts/:id{[0-9]+}/:author", (c) =>
  c.render(<Article id={c.req.param("id")} author={c.req.param("author")} />),
);

app.get("/ssr/titled/:title", (c) =>
  c.render(<section><h1>Page</h1></section>, { title: c.req.param("title") } as any),
);

// 6. Official hono/html tagged template + raw() AOT compilation
app.get("/tpl/:name", (c) =>
  c.html(html`<article><h1>${c.req.param("name")}</h1>${raw("<em>trusted</em>")}</article>`),
);

export default app;
