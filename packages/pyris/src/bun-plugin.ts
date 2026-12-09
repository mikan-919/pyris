import { findCachedBinary } from "./resolve-bin.js";

export type PyrisPluginOptions = {
  /** Path to the `pyris` CLI binary (defaults to cached/env binary or `"pyris"` on PATH). */
  bin?: string;
  /** Fail build if any dynamic fallback warning (`W001`) is emitted. */
  strict?: boolean;
  /** Minify the emitted JavaScript output with `oxc_minifier`. */
  minify?: boolean;
  /** Regex matching Hono entry files to compile ahead of time. */
  filter?: RegExp;
};

export interface PyrisBunPlugin {
  name: string;
  setup(build: {
    onLoad(
      constraints: { filter: RegExp },
      callback: (args: { path: string }) => { contents: string; loader: "js" },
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
 * Bun bundler plugin that ahead-of-time compiles Hono-compatible entry files with `pyris`.
 */
export function pyrisPlugin(options: PyrisPluginOptions = {}): PyrisBunPlugin {
  const bin = options.bin ?? findCachedBinary() ?? "pyris";
  const filter = options.filter ?? /\.hono\.(ts|tsx|js|mjs)$/;

  return {
    name: "pyris-aot-compiler",
    setup(build) {
      build.onLoad({ filter }, (args) => {
        const cmd = [bin, "build", args.path];
        if (options.strict) cmd.push("--strict");
        if (options.minify) cmd.push("--minify");

        const proc = Bun.spawnSync(cmd, {
          stdout: "pipe",
          stderr: "pipe",
        });

        if (proc.exitCode !== 0) {
          const stderr = new TextDecoder().decode(proc.stderr);
          throw new Error(`pyris build failed for ${args.path}:\n${stderr}`);
        }

        const contents = new TextDecoder().decode(proc.stdout);
        return { contents, loader: "js" };
      });
    },
  };
}
