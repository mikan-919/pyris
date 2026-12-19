import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, platform, arch, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO = "mikan-919/pyris";

export interface TargetInfo {
  triple: string;
  archive: "tar.gz" | "zip";
  binName: string;
}

export function getTargetInfo(p = platform(), a = arch()): TargetInfo {
  if (p === "darwin" && a === "arm64") {
    return { triple: "aarch64-apple-darwin", archive: "tar.gz", binName: "pyris" };
  }
  if (p === "darwin" && a === "x64") {
    return { triple: "x86_64-apple-darwin", archive: "tar.gz", binName: "pyris" };
  }
  if (p === "linux" && a === "x64") {
    // Prefer static musl binary so it runs cleanly on Alpine, NixOS, Ubuntu, and Debian
    return { triple: "x86_64-unknown-linux-musl", archive: "tar.gz", binName: "pyris" };
  }
  if (p === "win32" && a === "x64") {
    return { triple: "x86_64-pc-windows-msvc", archive: "zip", binName: "pyris.exe" };
  }
  throw new Error(
    `Unsupported platform for prebuilt pyris binary: ${p}/${a}. Set PYRIS_BIN to a locally compiled binary.`,
  );
}

export function getPackageVersion(): string {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    const pkgPath = join(here, "..", "package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { version?: string };
    return pkg.version ?? "0.1.0";
  } catch {
    return "0.1.0";
  }
}

function getCacheDir(version: string): string {
  const base =
    platform() === "win32"
      ? process.env.LOCALAPPDATA ?? join(homedir(), "AppData", "Local")
      : process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache");
  return join(base, "pyris", `v${version}`);
}

/**
 * Resolve an already-installed `pyris` binary synchronously (env override or local cache).
 * Returns `null` if the binary has not been cached yet.
 */
export function findCachedBinary(): string | null {
  if (process.env.PYRIS_BIN && existsSync(process.env.PYRIS_BIN)) {
    return process.env.PYRIS_BIN;
  }
  try {
    const target = getTargetInfo();
    const cached = join(getCacheDir(getPackageVersion()), target.binName);
    if (existsSync(cached)) return cached;
  } catch {
    // Unsupported platform — fall through
  }
  return null;
}

/**
 * Resolve the `pyris` native CLI binary, downloading it from GitHub Releases
 * into the local user cache on first run if not already available.
 */
export async function ensurePyrisBinary(): Promise<string> {
  const existing = findCachedBinary();
  if (existing) return existing;

  const version = getPackageVersion();
  const target = getTargetInfo();
  const cacheDir = getCacheDir(version);
  const binPath = join(cacheDir, target.binName);
  mkdirSync(cacheDir, { recursive: true });

  const url = `https://github.com/${REPO}/releases/download/v${version}/pyris-${target.triple}.${target.archive}`;
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) {
    throw new Error(
      `Failed to download pyris v${version} binary from ${url} (HTTP ${res.status}). ` +
        `You can also build from source and set PYRIS_BIN.`,
    );
  }

  const archivePath = join(tmpdir(), `pyris-${version}-${Date.now()}.${target.archive}`);
  const buf = new Uint8Array(await res.arrayBuffer());
  writeFileSync(archivePath, buf);

  try {
    if (target.archive === "tar.gz") {
      const ext = spawnSync("tar", ["-xzf", archivePath, "-C", cacheDir, target.binName], {
        stdio: "inherit",
      });
      if (ext.status !== 0) {
        throw new Error(`Failed to extract ${archivePath} with tar`);
      }
      chmodSync(binPath, 0o755);
    } else {
      const psArchive = archivePath.replace(/'/g, "''");
      const psCache = cacheDir.replace(/'/g, "''");
      const ext = spawnSync(
        "powershell",
        [
          "-NoProfile",
          "-Command",
          `Expand-Archive -Force -Path '${psArchive}' -DestinationPath '${psCache}'`,
        ],
        { stdio: "inherit" },
      );
      if (ext.status !== 0) {
        throw new Error(`Failed to extract ${archivePath} with Expand-Archive`);
      }
    }
  } finally {
    rmSync(archivePath, { force: true });
  }

  if (!existsSync(binPath)) {
    throw new Error(`Extracted archive did not contain ${target.binName} at ${binPath}`);
  }
  return binPath;
}
