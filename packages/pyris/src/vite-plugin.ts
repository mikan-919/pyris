import { spawnSync } from "node:child_process";
import { findCachedBinary } from "./resolve-bin.js";

export type PyrisVitePluginOptions = {
  /** Path to the `pyris` CLI binary (defaults to cached/env binary or `"pyris"` on PATH). */
  bin?: string;
  /** Fail build if any dynamic fallback warning (`W001`) is emitted. */
  strict?: boolean;
  /** Minify the emitted JavaScript output with `oxc_minifier`. */
  minify?: boolean;
  /** Emit a Source Map v3 object back to Vite/Rolldown (defaults to `true`). */
  sourcemap?: boolean;
  /** Regex matching Hono entry files to compile ahead of time. */
  filter?: RegExp;
};

type PyrisBuildJson = {
  code: string;
  map: Record<string, unknown> | null;
  dependencies: string[];
  diagnostics: string[];
};

export interface PyrisVitePlugin {
  name: string;
  enforce: "pre";
  load(
    this: {
      error(msg: string): never;
      warn(msg: string): void;
      addWatchFile?(id: string): void;
    },
    id: string,
  ): { code: string; map: Record<string, unknown> | null } | null;
}

/**
 * Vite / Rolldown plugin that ahead-of-time compiles Hono-compatible entry files with `pyris`,
 * tracks all resolved cross-file sub-app & JSX/barrel dependencies via `addWatchFile`,
 * and forwards Source Map v3 directly to Vite.
 */
export function pyrisVitePlugin(options: PyrisVitePluginOptions = {}): PyrisVitePlugin {
  const bin = options.bin ?? findCachedBinary() ?? "pyris";
  const filter = options.filter ?? /\.hono\.(ts|tsx|js|mjs)$/;
  const emitSourcemap = options.sourcemap !== false;

  return {
    name: "vite-plugin-pyris",
    enforce: "pre",
    load(id: string) {
      const cleanId = id.split("?")[0] ?? id;
      if (!filter.test(cleanId)) return null;

      const args = ["build", cleanId, "--json"];
      if (options.strict) args.push("--strict");
      if (options.minify) args.push("--minify");
      if (emitSourcemap) args.push("--sourcemap");

      const res = spawnSync(bin, args, { encoding: "utf8" });
      if (res.error) {
        this.error(`Failed to execute \`${bin}\`: ${res.error.message}`);
      }
      if (res.status !== 0) {
        this.error(`pyris build failed for ${cleanId}:\n${res.stderr}`);
      }

      let payload: PyrisBuildJson;
      try {
        payload = JSON.parse(res.stdout) as PyrisBuildJson;
      } catch (err) {
        this.error(
          `pyris returned invalid JSON for ${cleanId}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }

      if (typeof this.addWatchFile === "function") {
        for (const dep of payload.dependencies) {
          this.addWatchFile(dep);
        }
      }

      for (const diag of payload.diagnostics) {
        this.warn(diag);
      }
      if (res.stderr && res.stderr.trim().length > 0) {
        this.warn(res.stderr.trim());
      }

      return {
        code: payload.code,
        map: payload.map ?? null,
      };
    },
  };
}

export default pyrisVitePlugin;
