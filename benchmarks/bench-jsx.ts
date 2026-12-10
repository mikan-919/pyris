import { gzipSync } from "bun";
import honoApp from "./app-jsx.tsx";
import pyrisApp from "./dist/app-jsx.js";

type Scenario = {
  name: string;
  url: string;
};

const scenarios: Scenario[] = [
  { name: "Static JSX page (/)", url: "http://localhost/" },
  { name: "Nested Component SSR (/users/Alice)", url: "http://localhost/users/Alice" },
  {
    name: "Component SSR + XSS escape",
    url: "http://localhost/users/%3Cscript%3Ealert(1)%3C%2Fscript%3E",
  },
  {
    name: "Conditional + Style + Expr (/dashboard/alice/admin)",
    url: "http://localhost/dashboard/alice/admin",
  },
  {
    name: "List .map() 20 items (/list)",
    url: "http://localhost/list",
  },
  { name: "jsxRenderer Static (/ssr/home)", url: "http://localhost/ssr/home" },
  { name: "jsxRenderer + Dynamic Component (/ssr/posts/42/mikan)", url: "http://localhost/ssr/posts/42/mikan" },
  { name: "jsxRenderer + Custom Props (/ssr/titled/Pyris)", url: "http://localhost/ssr/titled/Pyris" },
  { name: "hono/html Tagged Template + raw (/tpl/Alice)", url: "http://localhost/tpl/Alice" },
];

async function verifyParity() {
  for (const sc of scenarios) {
    const hRes = await honoApp.fetch(new Request(sc.url));
    const pRes = await pyrisApp.fetch(new Request(sc.url));
    const hBody = await hRes.text();
    const pBody = await pRes.text();
    if (hRes.status !== pRes.status || hBody !== pBody) {
      throw new Error(
        `Parity mismatch on ${sc.name}:\nHono (${hRes.status}): ${JSON.stringify(hBody)}\nPyris (${pRes.status}): ${JSON.stringify(pBody)}`,
      );
    }
  }
  console.log("Parity check: OK (all JSX SSR scenarios match Hono v5 byte-for-byte)\n");
}

async function benchOne(
  fn: (req: Request) => Response | Promise<Response>,
  url: string,
  iters: number,
): Promise<number> {
  const req = new Request(url);
  for (let i = 0; i < 2000; i++) {
    const r = fn(req);
    if (r instanceof Promise) await r;
  }
  const start = performance.now();
  for (let i = 0; i < iters; i++) {
    const r = fn(req);
    if (r instanceof Promise) await r;
  }
  const elapsedSec = (performance.now() - start) / 1000;
  return iters / elapsedSec;
}

await verifyParity();

const ITERS = 100_000;
console.log(`Running hono/jsx SSR benchmark (${ITERS.toLocaleString()} req/scenario)...\n`);
console.log(
  `${"Scenario".padEnd(54)} | ${"Hono v5 (ops/s)".padStart(15)} | ${"Pyris AOT (ops/s)".padStart(17)} | ${"Speedup".padStart(8)}`,
);
console.log("-".repeat(103));

for (const sc of scenarios) {
  const hOps = await benchOne((r) => honoApp.fetch(r), sc.url, ITERS);
  const pOps = await benchOne((r) => pyrisApp.fetch(r), sc.url, ITERS);
  const ratio = pOps / hOps;
  console.log(
    `${sc.name.padEnd(54)} | ${Math.round(hOps).toLocaleString().padStart(15)} | ${Math.round(pOps).toLocaleString().padStart(17)} | ${(ratio.toFixed(2) + "x").padStart(8)}`,
  );
}

// Bundle size comparison
const honoBuilt = await Bun.build({
  entrypoints: ["./benchmarks/app-jsx.tsx"],
  minify: true,
  target: "browser",
});
const honoCode = await honoBuilt.outputs[0]!.text();
const pyrisCode = await Bun.file("./benchmarks/dist/app-jsx.min.js").text();

const hRaw = Buffer.byteLength(honoCode);
const hGz = gzipSync(Buffer.from(honoCode)).byteLength;
const pRaw = Buffer.byteLength(pyrisCode);
const pGz = gzipSync(Buffer.from(pyrisCode)).byteLength;
const red = ((1 - pGz / hGz) * 100).toFixed(1);

console.log("\nJSX SSR App Bundle Size (minified ESM + gzip):");
console.log(`  Hono v5 + hono/jsx + jsx-renderer: ${(hRaw / 1024).toFixed(2)} KB raw / ${(hGz / 1024).toFixed(2)} KB gz`);
console.log(`  Pyris AOT --minify               : ${(pRaw / 1024).toFixed(2)} KB raw / ${(pGz / 1024).toFixed(2)} KB gz (-${red}% gz)`);
