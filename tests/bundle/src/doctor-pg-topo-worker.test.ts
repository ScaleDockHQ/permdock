import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DIST = join(ROOT, "node_modules", "permdock", "dist");
const CANDIDATES = [
  "./pg-topo-worker.ts",
  "./cli/doctor/pg-topo-worker.js",
  "./pg-topo-worker.js",
] as const;

function files(dir: string): readonly string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? files(join(dir, entry.name))
      : entry.name.endsWith(".js")
        ? [join(dir, entry.name)]
        : [],
  );
}

describe("the built PD125 worker", () => {
  it("sits where the chunk that starts it looks for it", () => {
    const starters = files(DIST).filter((file) =>
      readFileSync(file, "utf8").includes("./cli/doctor/pg-topo-worker.js"),
    );
    expect(starters.length).toBeGreaterThan(0);
    for (const file of starters) {
      const found = CANDIDATES.some((candidate) =>
        existsSync(join(dirname(file), candidate)),
      );
      expect({ file, found }).toStrictEqual({ file, found: true });
    }
  });
});
