// Generates a 120-dynamic-route Hono app and benchmarks Hono v5 vs Pyris Compiled Segment Trie.
import { writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const lines: string[] = ['import { Hono } from "hono";', "const app = new Hono();"];
for (let i = 0; i < 100; i++) {
  lines.push(`app.get("/api/v1/res_${i}/:id", (c) => c.text("r${i}:" + c.req.param("id")));`);
}
for (let i = 0; i < 20; i++) {
  lines.push(
    `app.get("/api/v2/org_${i}/:org/item/:id", (c) => c.text(c.req.param("org") + ":" + c.req.param("id")));`,
  );
}
lines.push("export default app;");

writeFileSync("benchmarks/dist/app-large.ts", lines.join("\n"));

const build = spawnSync(
  "target/release/pyris",
  ["build", "benchmarks/dist/app-large.ts", "-o", "benchmarks/dist/app-large.pyris.js"],
  { encoding: "utf8" },
);
if (build.status !== 0) {
  throw new Error(`pyris build failed:\n${build.stderr}`);
}
console.log(build.stdout.trim());

const honoApp = (await import("./dist/app-large.ts")).default;
const pyrisApp = (await import("./dist/app-large.pyris.js")).default;

const scenarios = [
  { name: "120-dyn: First route (res_0)", url: "http://localhost/api/v1/res_0/42" },
  { name: "120-dyn: Middle route (res_50)", url: "http://localhost/api/v1/res_50/42" },
  { name: "120-dyn: Last route (res_99)", url: "http://localhost/api/v1/res_99/42" },
  { name: "120-dyn: Deep nested (org_19)", url: "http://localhost/api/v2/org_19/acme/item/999" },
  { name: "120-dyn: 404 Not Found", url: "http://localhost/api/v1/unknown/42" },
];

const WARMUP = 5_000;
const ITERS = 100_000;

for (const s of scenarios) {
  const r1 = await honoApp.fetch(new Request(s.url));
  const r2 = await pyrisApp.fetch(new Request(s.url));
  const t1 = await r1.text();
  const t2 = await r2.text();
  if (r1.status !== r2.status || t1 !== t2) {
    throw new Error(`Mismatch on ${s.name}: Hono=(${r1.status}, ${t1}) vs Pyris=(${r2.status}, ${t2})`);
  }
}
console.log("Parity check (120 dynamic routes): OK\n");

async function bench(fn: (r: Request) => Response | Promise<Response>, url: string) {
  const req = new Request(url);
  for (let i = 0; i < WARMUP; i++) await fn(req);
  const t0 = Bun.nanoseconds();
  for (let i = 0; i < ITERS; i++) await fn(req);
  const ns = Bun.nanoseconds() - t0;
  return (ITERS / ns) * 1e9;
}

console.log(
  `${"Scenario".padEnd(36)} | ${"Hono (ops/s)".padStart(14)} | ${"Pyris (ops/s)".padStart(14)} | ${"Speedup".padStart(8)}`,
);
console.log("-".repeat(82));

for (const s of scenarios) {
  const h = await bench((r) => honoApp.fetch(r), s.url);
  const p = await bench((r) => pyrisApp.fetch(r), s.url);
  console.log(
    `${s.name.padEnd(36)} | ${Math.round(h).toLocaleString().padStart(14)} | ${Math.round(p).toLocaleString().padStart(14)} | ${((p / h).toFixed(2) + "x").padStart(8)}`,
  );
}
