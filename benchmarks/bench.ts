import honoApp from "./app.ts";
import pyrisApp from "./dist/app.pyris.js";

type Scenario = {
  name: string;
  url: string;
  method?: string;
};

const scenarios: Scenario[] = [
  { name: "Static / (no mw)", url: "http://localhost/" },
  { name: "Static /api/v1/health (with mw)", url: "http://localhost/api/v1/health" },
  { name: "Param /users/:id", url: "http://localhost/users/42" },
  { name: "Nested 3 params", url: "http://localhost/orgs/pyris/repos/compiler/issues/123" },
  { name: "Regex /posts/:id{[0-9]+}", url: "http://localhost/posts/98765" },
  { name: "Wildcard /static/*", url: "http://localhost/static/assets/app.js" },
  { name: "404 Not Found", url: "http://localhost/non-existent-route" },
];

const WARMUP = 5_000;
const ITERS = 100_000;

async function verifyParity() {
  for (const s of scenarios) {
    const req1 = new Request(s.url, { method: s.method ?? "GET" });
    const req2 = new Request(s.url, { method: s.method ?? "GET" });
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
  url: string,
  method: string,
): Promise<{ opsPerSec: number; nsPerReq: number }> {
  const req = new Request(url, { method });

  // Warmup
  for (let i = 0; i < WARMUP; i++) {
    await fn(req);
  }

  const t0 = Bun.nanoseconds();
  for (let i = 0; i < ITERS; i++) {
    await fn(req);
  }
  const elapsedNs = Bun.nanoseconds() - t0;
  const nsPerReq = elapsedNs / ITERS;
  const opsPerSec = (ITERS / elapsedNs) * 1e9;
  return { opsPerSec, nsPerReq };
}

await verifyParity();
console.log("Parity check: OK (all 7 scenarios match Hono status & body)\n");

console.log(
  `${"Scenario".padEnd(34)} | ${"Hono (ops/s)".padStart(14)} | ${"Pyris (ops/s)".padStart(14)} | ${"Speedup".padStart(8)}`,
);
console.log("-".repeat(80));

for (const s of scenarios) {
  const method = s.method ?? "GET";
  const h = await benchOne((r) => honoApp.fetch(r), s.url, method);
  const p = await benchOne((r) => pyrisApp.fetch(r), s.url, method);
  const ratio = p.opsPerSec / h.opsPerSec;
  console.log(
    `${s.name.padEnd(34)} | ${Math.round(h.opsPerSec).toLocaleString().padStart(14)} | ${Math.round(p.opsPerSec).toLocaleString().padStart(14)} | ${(ratio.toFixed(2) + "x").padStart(8)}`,
  );
}
