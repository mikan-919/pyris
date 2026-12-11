import { findCachedBinary } from "./resolve-bin.js";

export type PyrisPluginOptions = {
  /** Path to the `pyris` CLI binary (defaults to cached/env binary or `"pyris"` on PATH). */
  bin?: string;
  /** Fail build if any dynamic fallback warning (`W001`) is emitted. */
  strict?: boolean;
  /** Minify the emitted JavaScript output with `oxc_minifier`. */
  minify?: boolean;
  /** Attach an inline Source Map v3 comment for Bun stack traces & bundling (defaults to `true`). */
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

export interface PyrisBunPlugin {
  name: string;
  setup(build: {
    onLoad(
      constraints: { filter: RegExp },
      callback: (args: { path: string }) => {
        contents: string;
        loader: "js";
        watchFiles?: string[];
      },
    ): void;
  }): void;
}

declare const Bun: {
  spawnSync(
    cmd: string[],
    options: { stdout: "pipe"; stderr: "pipe" },
  ): { exitCode: number; stdout: Uint8Array; stderr: Uint8Array };
};

/**
 * Bun bundler/runtime plugin that ahead-of-time compiles Hono-compatible entry files with `pyris`,
 * attaches inline Source Map v3, and reports resolved cross-file dependencies.
 */
export function pyrisPlugin(options: PyrisPluginOptions = {}): PyrisBunPlugin {
  const bin = options.bin ?? findCachedBinary() ?? "pyris";
  const filter = options.filter ?? /\.hono\.(ts|tsx|js|mjs)$/;
  const emitSourcemap = options.sourcemap !== false;

  return {
    name: "pyris-aot-compiler",
    setup(build) {
      build.onLoad({ filter }, (args) => {
        const cmd = [bin, "build", args.path, "--json"];
        if (options.strict) cmd.push("--strict");
        if (options.minify) cmd.push("--minify");
        if (emitSourcemap) cmd.push("--sourcemap");

        const proc = Bun.spawnSync(cmd, {
          stdout: "pipe",
          stderr: "pipe",
        });

        if (proc.exitCode !== 0) {
          const stderr = new TextDecoder().decode(proc.stderr);
          throw new Error(`pyris build failed for ${args.path}:\n${stderr}`);
        }

        const rawStdout = new TextDecoder().decode(proc.stdout);
        const payload = JSON.parse(rawStdout) as PyrisBuildJson;

        let contents = payload.code;
        if (emitSourcemap && payload.map) {
          const b64 = Buffer.from(JSON.stringify(payload.map), "utf8").toString("base64");
          contents += `\n//# sourceMappingURL=data:application/json;base64,${b64}\n`;
        }

        return {
          contents,
          loader: "js",
          watchFiles: payload.dependencies,
        };
      });
    },
  };
}
