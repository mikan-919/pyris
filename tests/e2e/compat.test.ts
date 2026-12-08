import { describe, expect, test } from "bun:test";
import honoApp from "./compat.ts";
import pyrisApp from "./dist/compat.js";

type Case = {
  name: string;
  path: string;
  init?: RequestInit;
  checkHeaders?: string[];
};

const cases: Case[] = [
  {
    name: "3-layer onion middleware execution order",
    path: "/onion/test",
    checkHeaders: ["x-trace"],
  },
  { name: "static route precedes dynamic param (/users/me)", path: "/users/me" },
  { name: "dynamic param fallback (/users/42)", path: "/users/42" },
  { name: "regex param matches numeric (/books/123)", path: "/books/123" },
  { name: "generic param matches non-numeric (/books/rust-guide)", path: "/books/rust-guide" },
  { name: "same-path multi-registration fallthrough via next()", path: "/fall" },
  {
    name: "middleware replaces c.res after next()",
    path: "/replace/hello",
    checkHeaders: ["x-replaced"],
  },
  { name: "204 No Content empty body", path: "/status/204" },
  {
    name: "202 JSON with custom header argument",
    path: "/status/202",
    init: { method: "POST" },
    checkHeaders: ["x-custom"],
  },
  { name: "query edge cases (?a=&k=1&k=2)", path: "/query-edge?a=&k=1&k=2" },
  {
    name: "case-insensitive request header + text body",
    path: "/headers-echo",
    init: {
      method: "POST",
      headers: { "x-custom-token": "tok-99" },
      body: "raw-text-body",
    },
  },
  { name: "chained optional params: 0 args (/opt)", path: "/opt" },
  { name: "chained optional params: 1 arg (/opt/one)", path: "/opt/one" },
  { name: "chained optional params: 2 args (/opt/one/two)", path: "/opt/one/two" },
  { name: "static precedes wildcard (/wild/exact)", path: "/wild/exact" },
  { name: "wildcard matches deep path (/wild/a/b/c)", path: "/wild/a/b/c" },
  {
    name: "custom HTTP verb via app.on(PURGE)",
    path: "/cache/homepage",
    init: { method: "PURGE" },
  },
  { name: "double next() triggers error caught by onError", path: "/double-next" },
  { name: "PUT /verbs", path: "/verbs", init: { method: "PUT" } },
  { name: "PATCH /verbs", path: "/verbs", init: { method: "PATCH" } },
  { name: "DELETE /verbs", path: "/verbs", init: { method: "DELETE" } },
  { name: "404 unmatched route", path: "/no-such-endpoint" },
];

describe("Differential Hono v5 Parity Suite (Pyris === Hono)", () => {
  for (const tc of cases) {
    test(tc.name, async () => {
      const rHono = await honoApp.request(tc.path, tc.init);
      const rPyris = await pyrisApp.request(tc.path, tc.init);

      expect(rPyris.status).toBe(rHono.status);
      expect(await rPyris.text()).toBe(await rHono.text());

      if (tc.checkHeaders) {
        for (const h of tc.checkHeaders) {
          expect(rPyris.headers.get(h)).toBe(rHono.headers.get(h));
        }
      }
    });
  }
});
