/**
 * Bundle size comparison: Hono v5 (bundled + minified) vs Pyris AOT (`--minify`).
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const distDir = join(import.meta.dir, "dist");
mkdirSync(distDir, { recursive: true });

const minimalSrc = `import { Hono } from "hono";
const app = new Hono();
app.get("/", (c) => c.text("Hello Cloudflare!"));
app.get("/health", (c) => c.json({ ok: true }));
export default app;
`;
const minimalPath = join(distDir, "minimal.ts");
writeFileSync(minimalPath, minimalSrc);

const pyrisBin = join(import.meta.dir, "..", "target", "release", "pyris");

interface SizeRow {
  name: string;
  honoRaw: number;
  honoGzip: number;
  pyrisRaw: number;
  pyrisGzip: number;
}

async function measureApp(name: string, entryPath: string): Promise<SizeRow> {
  const honoBuild = await Bun.build({
    entrypoints: [entryPath],
    minify: true,
    target: "browser",
  });
  if (!honoBuild.success) {
    throw new Error(`Bun.build failed for ${entryPath}`);
  }
  const honoBytes = new Uint8Array(await honoBuild.outputs[0]!.arrayBuffer());
  const honoGzip = Bun.gzipSync(honoBytes);

  const proc = Bun.spawnSync([pyrisBin, "build", entryPath, "--minify"], {
    stdout: "pipe",
    stderr: "pipe",
  });
  if (proc.exitCode !== 0) {
    throw new Error(`pyris build failed: ${new TextDecoder().decode(proc.stderr)}`);
  }
  const pyrisBytes = new Uint8Array(proc.stdout);
  const pyrisGzip = Bun.gzipSync(pyrisBytes);

  return {
    name,
    honoRaw: honoBytes.byteLength,
    honoGzip: honoGzip.byteLength,
    pyrisRaw: pyrisBytes.byteLength,
    pyrisGzip: pyrisGzip.byteLength,
  };
}

function fmtKB(bytes: number): string {
  return `${(bytes / 1024).toFixed(2)} KB`;
}

const rows: SizeRow[] = [
  await measureApp("Minimal Worker (2 routes)", minimalPath),
  await measureApp("20-Route Mixed App (app.ts)", join(import.meta.dir, "app.ts")),
  await measureApp(
    "Cloudflare Worker Example",
    join(import.meta.dir, "..", "examples", "cloudflare-workers", "src", "index.ts"),
  ),
];

console.log("Bundle Size Comparison (Hono v5 minified vs Pyris AOT --minify)\n");
console.log(
  "App".padEnd(28) +
    " | " +
    "Hono (raw/gz)".padStart(19) +
    " | " +
    "Pyris (raw/gz)".padStart(19) +
    " | " +
    "Reduction (gz)".padStart(14),
);
console.log("-".repeat(89));

for (const r of rows) {
  const reduction = ((1 - r.pyrisGzip / r.honoGzip) * 100).toFixed(1);
  console.log(
    r.name.padEnd(28) +
      " | " +
      `${fmtKB(r.honoRaw)} / ${fmtKB(r.honoGzip)}`.padStart(19) +
      " | " +
      `${fmtKB(r.pyrisRaw)} / ${fmtKB(r.pyrisGzip)}`.padStart(19) +
      " | " +
      `-${reduction}%`.padStart(14),
  );
}
