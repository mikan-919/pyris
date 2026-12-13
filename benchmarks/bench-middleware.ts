import honoApp from "./app-middleware.ts";
import pyrisApp from "./dist/app-middleware.pyris.js";

type Scenario = {
  name: string;
  url: string;
  method?: string;
  headers?: Record<string, string>;
};

const scenarios: Scenario[] = [
  {
    name: "CORS + SecureHeaders (GET)",
    url: "http://localhost/api/ping",
    headers: { origin: "https://example.com" },
  },
  {
    name: "CORS Preflight (OPTIONS 204)",
    url: "http://localhost/api/ping",
    method: "OPTIONS",
    headers: { origin: "https://example.com" },
  },
  {
    name: "RequestId + c.set/c.var (GET)",
    url: "http://localhost/trace/info",
    headers: { "x-request-id": "req-bench-001", "x-tenant": "acme" },
  },
  {
    name: "Custom Guard (401 reject)",
    url: "http://localhost/guard/admin/stats",
  },
  {
    name: "Custom Guard + HTTPExc (200)",
    url: "http://localhost/guard/admin/stats",
    headers: { "x-api-key": "secret-key", "x-role": "admin" },
  },
  {
    name: "Async Guard + Cookie (200)",
    url: "http://localhost/async-auth/me",
    headers: { cookie: "sid=valid-tok" },
  },
  {
    name: "CSRF + POST (200)",
    url: "http://localhost/csrf/action",
    method: "POST",
    headers: { "sec-fetch-site": "same-origin", origin: "https://example.com" },
  },
];

const WARMUP = 5_000;
const ITERS = 100_000;

async function verifyParity() {
  for (const s of scenarios) {
    const req1 = new Request(s.url, { method: s.method ?? "GET", headers: s.headers });
    const req2 = new Request(s.url, { method: s.method ?? "GET", headers: s.headers });
    const rHono = await honoApp.fetch(req1);
    const rPyris = await pyrisApp.fetch(req2);
    const bHono = await rHono.text();
    const bPyris = await rPyris.text();
    if (rHono.status !== rPyris.status || bHono !== bPyris) {
      throw new Error(
        `Parity mismatch on ${s.name}: Hono=(${rHono.status}, ${bHono}) vs Pyris=(${rPyris.status}, ${bPyris})`,
      );
    }
  }
}

async function benchOne(
  fn: (req: Request) => Response | Promise<Response>,
  s: Scenario,
): Promise<number> {
  const req = new Request(s.url, { method: s.method ?? "GET", headers: s.headers });
  for (let i = 0; i < WARMUP; i++) {
    await fn(req);
  }
  const t0 = Bun.nanoseconds();
  for (let i = 0; i < ITERS; i++) {
    await fn(req);
  }
  const elapsedNs = Bun.nanoseconds() - t0;
  return (ITERS / elapsedNs) * 1e9;
}

await verifyParity();
console.log(`Parity check: OK (all ${scenarios.length} middleware scenarios match Hono v5 status & body)\n`);

console.log(
  `${"Scenario".padEnd(32)} | ${"Hono (ops/s)".padStart(14)} | ${"Pyris (ops/s)".padStart(14)} | ${"Speedup".padStart(8)}`,
);
console.log("-".repeat(78));

for (const s of scenarios) {
  const h = await benchOne((r) => honoApp.fetch(r), s);
  const p = await benchOne((r) => pyrisApp.fetch(r), s);
  const ratio = p / h;
  console.log(
    `${s.name.padEnd(32)} | ${Math.round(h).toLocaleString().padStart(14)} | ${Math.round(p).toLocaleString().padStart(14)} | ${(ratio.toFixed(2) + "x").padStart(8)}`,
  );
}
