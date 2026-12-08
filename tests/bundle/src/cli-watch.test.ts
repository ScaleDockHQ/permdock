import { spawn } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(ROOT, "node_modules", "permdock", "dist", "cli", "bin.js");
const FIXTURE = join(ROOT, "..", "integration", "fixtures", "generate-perf");

/**
 * Runs the built `permdock generate --watch` until its first run settles or
 * `limitMs` passes, then stops it, and returns everything it printed.
 */
function watchOnce(cwd: string, limitMs: number): Promise<string> {
  return new Promise((done) => {
    const child = spawn(process.execPath, [BIN, "generate", "--watch"], {
      cwd,
      env: { ...process.env, PERMDOCK_AGENT: "no" },
    });
    let output = "";
    const stop = () => {
      clearTimeout(timer);
      child.kill();
    };
    const timer = setTimeout(stop, limitMs);
    const read = (chunk: Buffer) => {
      output += chunk.toString("utf8");
      if (/Generated|Unchanged|missing from this build/u.test(output)) {
        stop();
      }
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.on("close", () => done(output));
  });
}

describe("the built permdock generate --watch", () => {
  it("finds its worker module in the build and runs once", async () => {
    mkdirSync(join(ROOT, "tmp"), { recursive: true });
    const cwd = mkdtempSync(join(ROOT, "tmp", "watch-"));
    try {
      cpSync(FIXTURE, cwd, { recursive: true });
      const output = await watchOnce(cwd, 20_000);
      expect(output).not.toContain("missing from this build");
      expect(output).toMatch(/Generated|Unchanged/u);
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});
