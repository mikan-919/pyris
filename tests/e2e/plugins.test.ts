import { describe, expect, test } from "bun:test";
import path from "node:path";
import { pyrisVitePlugin } from "../../packages/pyris/src/vite-plugin";
import { pyrisPlugin } from "../../packages/pyris/src/bun-plugin";

const PYRIS_BIN = path.resolve(import.meta.dir, "../../target/debug/pyris");
const ECOSYSTEM_ENTRY = path.resolve(import.meta.dir, "hono-ecosystem.tsx");
const MULTI_ENTRY = path.resolve(import.meta.dir, "multi/index.ts");

describe("Pyris Vite & Bun Plugins (dependency tracking & Source Map v3)", () => {
  test("pyrisVitePlugin emits Source Map v3 and calls addWatchFile for cross-file JSX & barrel deps", () => {
    const plugin = pyrisVitePlugin({
      bin: PYRIS_BIN,
      filter: /\.tsx$/,
    });

    const watched: string[] = [];
    const warnings: string[] = [];
    const ctx = {
      error(msg: string): never {
        throw new Error(msg);
      },
      warn(msg: string) {
        warnings.push(msg);
      },
      addWatchFile(id: string) {
        watched.push(id);
      },
    };

    const result = plugin.load.call(ctx, `${ECOSYSTEM_ENTRY}?v=1`);
    expect(result).not.toBeNull();
    expect(result!.code).not.toContain("./jsx-barrel");
    expect(result!.code).not.toContain("hono/jsx/jsx-runtime");

    // Source Map v3 returned directly to Vite
    expect(result!.map).not.toBeNull();
    expect(result!.map!.version).toBe(3);
    expect(typeof result!.map!.mappings).toBe("string");
    expect((result!.map!.mappings as string).length).toBeGreaterThan(0);

    // Every cross-file JSX component & barrel file is registered via addWatchFile
    const watchedNames = watched.map((p) => path.basename(p));
    expect(watchedNames).toContain("jsx-components.tsx");
    expect(watchedNames).toContain("index.ts");
    expect(watchedNames).toContain("Card.tsx");
    expect(watchedNames).toContain("Tag.tsx");
  });

  test("pyrisVitePlugin tracks cross-file app.route() sub-app dependencies", () => {
    const plugin = pyrisVitePlugin({
      bin: PYRIS_BIN,
      filter: /multi\/index\.ts$/,
      sourcemap: false,
    });

    const watched: string[] = [];
    const ctx = {
      error(msg: string): never {
        throw new Error(msg);
      },
      warn() {},
      addWatchFile(id: string) {
        watched.push(id);
      },
    };

    const result = plugin.load.call(ctx, MULTI_ENTRY);
    expect(result).not.toBeNull();
    expect(result!.map).toBeNull();
    expect(watched.length).toBeGreaterThanOrEqual(2);
  });

  test("pyrisPlugin (Bun) attaches inline Source Map v3 and returns watchFiles", () => {
    const plugin = pyrisPlugin({
      bin: PYRIS_BIN,
      filter: /\.tsx$/,
    });

    let capturedCallback:
      | ((args: { path: string }) => { contents: string; loader: "js"; watchFiles?: string[] })
      | null = null;

    plugin.setup({
      onLoad(_constraints, cb) {
        capturedCallback = cb;
      },
    });

    expect(capturedCallback).not.toBeNull();
    const out = capturedCallback!({ path: ECOSYSTEM_ENTRY });
    expect(out.loader).toBe("js");
    expect(out.contents).not.toContain("./jsx-barrel");
    expect(out.contents).not.toContain("hono/jsx/jsx-runtime");

    // Verify inline base64 Source Map v3
    const match = out.contents.match(
      /\/\/# sourceMappingURL=data:application\/json;base64,([A-Za-z0-9+/=]+)/,
    );
    expect(match).not.toBeNull();
    const decoded = JSON.parse(Buffer.from(match![1]!, "base64").toString("utf8"));
    expect(decoded.version).toBe(3);
    expect(typeof decoded.mappings).toBe("string");

    // Verify watchFiles includes transitive JSX/barrel dependencies
    const watchNames = (out.watchFiles ?? []).map((p) => path.basename(p));
    expect(watchNames).toContain("Card.tsx");
    expect(watchNames).toContain("Tag.tsx");
  });
});
