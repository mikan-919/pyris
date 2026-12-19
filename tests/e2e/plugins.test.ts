import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { pyrisVitePlugin } from "../../packages/pyris/src/vite-plugin";
import { pyrisPlugin } from "../../packages/pyris/src/bun-plugin";

const PYRIS_BIN = path.resolve(import.meta.dir, "../../target/debug/pyris");
const ECOSYSTEM_ENTRY = path.resolve(import.meta.dir, "hono-ecosystem.tsx");
const MULTI_ENTRY = path.resolve(import.meta.dir, "multi/index.ts");

describe("Pyris Vite & Bun Plugins (dependency tracking, Source Map v3 & live app integration)", () => {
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

  test("Vite & Bun plugins track transitive non-inlined TS utilities, execute compiled app fetch(), and recover after syntax errors", async () => {
    const tmpDir = mkdtempSync(path.join(tmpdir(), "pyris-plugin-app-"));
    mkdirSync(path.join(tmpDir, "routes"), { recursive: true });
    mkdirSync(path.join(tmpDir, "lib"), { recursive: true });

    const metaFile = path.join(tmpDir, "lib/meta.ts");
    const utilFile = path.join(tmpDir, "lib/util.ts");
    const subFile = path.join(tmpDir, "routes/api.ts");
    const entryFile = path.join(tmpDir, "server.tsx");

    writeFileSync(metaFile, `export const SERVICE_NAME = "pyris-edge";\n`);
    writeFileSync(
      utilFile,
      `import { SERVICE_NAME } from "./meta";\nexport function describeService(tag: string) { return SERVICE_NAME + ":" + tag; }\n`,
    );
    writeFileSync(
      subFile,
      `import { Hono } from "hono";\nconst api = new Hono();\napi.get("/health", (c) => c.json({ ok: true }));\nexport default api;\n`,
    );
    writeFileSync(
      entryFile,
      `import { Hono } from "hono";
import api from "./routes/api";
import { describeService } from "./lib/util";

const Chip = ({ text }: { text: string }) => <span data-chip="1">{text}</span>;

const app = new Hono();
app.route("/api", api);
app.get("/info/:tag", (c) => c.text(describeService(c.req.param("tag"))));
app.get("/chip/:text", (c) => c.html(<Chip text={c.req.param("text")} />));
export default app;
`,
    );

    try {
      const vite = pyrisVitePlugin({ bin: PYRIS_BIN, filter: /server\.tsx$/ });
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

      const built = vite.load.call(ctx, entryFile);
      expect(built).not.toBeNull();
      const watchedBase = watched.map((p) => path.basename(p));
      expect(watchedBase).toContain("api.ts");
      expect(watchedBase).toContain("util.ts");
      expect(watchedBase).toContain("meta.ts");

      // Write transformed output into tmpDir and execute real Web Standards fetch() calls
      const outMjs = path.join(tmpDir, "built-vite.mjs");
      writeFileSync(outMjs, built!.code);
      const appMod = (await import(`${pathToFileURL(outMjs).href}?v=1`)).default;

      const r1 = await appMod.fetch(new Request("http://localhost/api/health"));
      expect(r1.status).toBe(200);
      expect(await r1.json()).toEqual({ ok: true });

      const r2 = await appMod.fetch(new Request("http://localhost/info/v106"));
      expect(await r2.text()).toBe("pyris-edge:v106");

      const r3 = await appMod.fetch(new Request("http://localhost/chip/hello"));
      expect(await r3.text()).toBe('<span data-chip="1">hello</span>');

      // Introduce syntax error -> Vite & Bun plugins surface error cleanly, then recover once fixed
      writeFileSync(subFile, `import { Hono } from "hono";\nconst api = new Hono(;\n`);
      expect(() => vite.load.call(ctx, entryFile)).toThrow(/pyris build failed/);

      writeFileSync(
        subFile,
        `import { Hono } from "hono";\nconst api = new Hono();\napi.get("/health", (c) => c.json({ ok: true, rev: 2 }));\nexport default api;\n`,
      );

      const bunPlugin = pyrisPlugin({ bin: PYRIS_BIN, filter: /server\.tsx$/ });
      let onLoadCb: ((args: { path: string }) => { contents: string; watchFiles?: string[] }) | null =
        null;
      bunPlugin.setup({
        onLoad(_c, cb) {
          onLoadCb = cb;
        },
      });
      const bunOut = onLoadCb!({ path: entryFile });
      const bunWatched = (bunOut.watchFiles ?? []).map((p) => path.basename(p));
      expect(bunWatched).toContain("api.ts");
      expect(bunWatched).toContain("util.ts");
      expect(bunWatched).toContain("meta.ts");

      const outBunMjs = path.join(tmpDir, "built-bun.mjs");
      writeFileSync(outBunMjs, bunOut.contents);
      const bunMod = (await import(`${pathToFileURL(outBunMjs).href}?v=2`)).default;
      const rRecovered = await bunMod.fetch(new Request("http://localhost/api/health"));
      expect(await rRecovered.json()).toEqual({ ok: true, rev: 2 });
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
