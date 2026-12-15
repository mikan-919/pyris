import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

async function waitForText(url: string, expected: string, timeoutMs = 8000): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  let last = "";
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) {
        const text = await res.text();
        last = text;
        if (text === expected) return text;
      }
    } catch {
      // server still starting
    }
    await Bun.sleep(100);
  }
  throw new Error(`Timed out waiting for ${url} to return ${JSON.stringify(expected)} (last: ${JSON.stringify(last)})`);
}

describe("Feature #5: pyris dev — Zero-Downtime Hot Reload Dev Server", () => {
  test("serves compiled app and hot-reloads in-process without restarting on file edits", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "pyris-dev-e2e-"));
    const entryFile = join(tmpDir, "app.ts");
    const port = 34000 + Math.floor(Math.random() * 10000);
    const pyrisBin = resolve(import.meta.dir, "../../target/debug/pyris");

    writeFileSync(
      entryFile,
      `import { Hono } from "hono";
const app = new Hono();
app.get("/version", (c) => c.text("v1"));
export default app;
`,
    );

    const proc = Bun.spawn([pyrisBin, "dev", entryFile, "--port", String(port), "--no-log"], {
      cwd: tmpDir,
      stdout: "pipe",
      stderr: "pipe",
    });

    let stdoutBuf = "";
    const reader = proc.stdout.getReader();
    const decoder = new TextDecoder();
    const pump = (async () => {
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          stdoutBuf += decoder.decode(value, { stream: true });
        }
      } catch {
        // closed on kill
      }
    })();

    try {
      const v1 = await waitForText(`http://127.0.0.1:${port}/version`, "v1");
      expect(v1).toBe("v1");

      // Trigger hot reload by editing entry file
      await Bun.sleep(200);
      writeFileSync(
        entryFile,
        `import { Hono } from "hono";
const app = new Hono();
app.get("/version", (c) => c.text("v2-hot"));
export default app;
`,
      );

      const v2 = await waitForText(`http://127.0.0.1:${port}/version`, "v2-hot");
      expect(v2).toBe("v2-hot");
      expect(stdoutBuf).toContain("hot-reloaded");
    } finally {
      proc.kill();
      await proc.exited;
      await pump;
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
