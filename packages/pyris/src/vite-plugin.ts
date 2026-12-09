import { spawnSync } from "node:child_process";
import { findCachedBinary } from "./resolve-bin.js";

export type PyrisVitePluginOptions = {
  /** Path to the `pyris` CLI binary (defaults to cached/env binary or `"pyris"` on PATH). */
  bin?: string;
  /** Fail build if any dynamic fallback warning (`W001`) is emitted. */
  strict?: boolean;
  /** Minify the emitted JavaScript output with `oxc_minifier`. */
  minify?: boolean;
  /** Regex matching Hono entry files to compile ahead of time. */
  filter?: RegExp;
};

export interface PyrisVitePlugin {
  name: string;
  enforce: "pre";
  load(
    this: { error(msg: string): never; warn(msg: string): void },
    id: string,
  ): { code: string; map: null } | null;
}

/**
 * Vite / Rolldown plugin that ahead-of-time compiles Hono-compatible entry files with `pyris`.
 */
export function pyrisVitePlugin(options: PyrisVitePluginOptions = {}): PyrisVitePlugin {
  const bin = options.bin ?? findCachedBinary() ?? "pyris";
  const filter = options.filter ?? /\.hono\.(ts|tsx|js|mjs)$/;

  return {
    name: "vite-plugin-pyris",
    enforce: "pre",
    load(id: string) {
      const cleanId = id.split("?")[0] ?? id;
      if (!filter.test(cleanId)) return null;

      const args = ["build", cleanId];
      if (options.strict) args.push("--strict");
      if (options.minify) args.push("--minify");

      const res = spawnSync(bin, args, { encoding: "utf8" });
      if (res.error) {
        this.error(`Failed to execute \`${bin}\`: ${res.error.message}`);
      }
      if (res.status !== 0) {
        this.error(`pyris build failed for ${cleanId}:\n${res.stderr}`);
      }
      if (res.stderr && res.stderr.trim().length > 0) {
        this.warn(res.stderr.trim());
      }

      return {
        code: res.stdout,
        map: null,
      };
    },
  };
}

export default pyrisVitePlugin;
