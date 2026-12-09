#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { ensurePyrisBinary } from "./resolve-bin.js";

async function main() {
  const bin = await ensurePyrisBinary();
  const res = spawnSync(bin, process.argv.slice(2), {
    stdio: "inherit",
  });
  if (res.error) {
    console.error(`pyris: failed to execute ${bin}: ${res.error.message}`);
    process.exit(1);
  }
  process.exit(res.status ?? 1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
