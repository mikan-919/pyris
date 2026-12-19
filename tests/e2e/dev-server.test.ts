import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

async function waitForText(url: string, expected: string, timeoutMs = 10000): Promise<string> {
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
      // server still starting or restarting worker
    }
    await Bun.sleep(100);
  }
  throw new Error(
    `Timed out waiting for ${url} to return ${JSON.stringify(expected)} (last: ${JSON.stringify(last)})`,
  );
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

  test("hot-reloads cross-file sub-apps, JSX components & relative TS utilities, and survives & recovers from compile errors", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "pyris-dev-multifile-"));
    mkdirSync(join(tmpDir, "routes"), { recursive: true });
    mkdirSync(join(tmpDir, "ui"), { recursive: true });
    mkdirSync(join(tmpDir, "lib"), { recursive: true });

    const entryFile = join(tmpDir, "app.tsx");
    const subAppFile = join(tmpDir, "routes/users.ts");
    const badgeFile = join(tmpDir, "ui/Badge.tsx");
    const bannerFile = join(tmpDir, "lib/banner.ts");
    const port = 44000 + Math.floor(Math.random() * 10000);
    const pyrisBin = resolve(import.meta.dir, "../../target/debug/pyris");

    writeFileSync(
      subAppFile,
      `import { Hono } from "hono";
const users = new Hono();
users.get("/:id", (c) => c.text("user-v1:" + c.req.param("id")));
export default users;
`,
    );
    writeFileSync(
      badgeFile,
      `export const Badge = ({ label }: { label: string }) => <span class="v1">{label}</span>;
`,
    );
    writeFileSync(
      bannerFile,
      `export function getBanner(): string { return "banner-v1"; }
`,
    );
    writeFileSync(
      entryFile,
      `import { Hono } from "hono";
import users from "./routes/users";
import { Badge } from "./ui/Badge";
import { getBanner } from "./lib/banner";

const app = new Hono();
app.route("/users", users);
app.get("/badge/:label", (c) => c.html(<Badge label={c.req.param("label")} />));
app.get("/banner", (c) => c.text(getBanner()));
export default app;
`,
    );

    const proc = Bun.spawn([pyrisBin, "dev", entryFile, "--port", String(port), "--no-log"], {
      cwd: tmpDir,
      stdout: "pipe",
      stderr: "pipe",
    });

    let stderrBuf = "";
    const outReader = proc.stdout.getReader();
    const errReader = proc.stderr.getReader();
    const decoder = new TextDecoder();
    const pumpOut = (async () => {
      try {
        while (true) {
          const { done } = await outReader.read();
          if (done) break;
        }
      } catch {}
    })();
    const pumpErr = (async () => {
      try {
        while (true) {
          const { done, value } = await errReader.read();
          if (done) break;
          stderrBuf += decoder.decode(value, { stream: true });
        }
      } catch {}
    })();

    try {
      const base = `http://127.0.0.1:${port}`;
      expect(await waitForText(`${base}/users/7`, "user-v1:7")).toBe("user-v1:7");
      expect(await waitForText(`${base}/badge/pro`, '<span class="v1">pro</span>')).toBe(
        '<span class="v1">pro</span>',
      );
      expect(await waitForText(`${base}/banner`, "banner-v1")).toBe("banner-v1");

      // 1. Cross-file app.route() sub-app edit + JSX component edit
      await Bun.sleep(250);
      writeFileSync(
        subAppFile,
        `import { Hono } from "hono";
const users = new Hono();
users.get("/:id", (c) => c.text("user-v2:" + c.req.param("id")));
export default users;
`,
      );
      writeFileSync(
        badgeFile,
        `export const Badge = ({ label }: { label: string }) => <strong class="v2">{label}</strong>;
`,
      );
      expect(await waitForText(`${base}/users/7`, "user-v2:7")).toBe("user-v2:7");
      expect(await waitForText(`${base}/badge/pro`, '<strong class="v2">pro</strong>')).toBe(
        '<strong class="v2">pro</strong>',
      );

      // 2. Syntax error in sub-app: dev server must NOT crash and must keep serving last valid build
      await Bun.sleep(250);
      writeFileSync(
        subAppFile,
        `import { Hono } from "hono";
const users = new Hono(; // intentional syntax error
export default users;
`,
      );
      await Bun.sleep(600);
      const stillAlive = await fetch(`${base}/users/7`);
      expect(stillAlive.status).toBe(200);
      expect(await stillAlive.text()).toBe("user-v2:7");
      expect(stderrBuf).toContain("error[E000]");

      // 3. Fix syntax error -> automatic recovery to v3
      await Bun.sleep(250);
      writeFileSync(
        subAppFile,
        `import { Hono } from "hono";
const users = new Hono();
users.get("/:id", (c) => c.text("user-v3-recovered:" + c.req.param("id")));
export default users;
`,
      );
      expect(await waitForText(`${base}/users/7`, "user-v3-recovered:7")).toBe(
        "user-v3-recovered:7",
      );

      // 4. Edit non-inlined relative TS utility -> fresh ESM value without stale module cache
      await Bun.sleep(250);
      writeFileSync(
        bannerFile,
        `export function getBanner(): string { return "banner-v2-fresh"; }
`,
      );
      expect(await waitForText(`${base}/banner`, "banner-v2-fresh")).toBe("banner-v2-fresh");
    } finally {
      proc.kill();
      await proc.exited;
      await Promise.all([pumpOut, pumpErr]);
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
