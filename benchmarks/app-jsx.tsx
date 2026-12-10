/** @jsxImportSource hono/jsx */
import { Hono } from "hono";
import { jsxRenderer } from "hono/jsx-renderer";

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

// 3. Official hono/jsx-renderer middleware + c.render() AOT layout fusion
app.use(
  "/ssr/*",
  jsxRenderer(({ children }) => (
    <html lang="en">
      <head>
        <meta charset="utf-8" />
        <title>SSR Layout</title>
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

export default app;
