# Pyris + Node.js Starter

```bash
npx pyris build src/index.ts -o dist/index.js --minify --sourcemap
```

Serve the compiled `dist/index.js` with `@hono/node-server`:

```js
import { serve } from "@hono/node-server";
import app from "./dist/index.js";

serve({ fetch: app.fetch, port: 3000 });
```
