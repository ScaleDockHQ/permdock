import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import type { SuppressionCounts } from "./check-suppression-budget.ts";

import { compareBudget, scanSuppressions } from "./check-suppression-budget.ts";

const roots: string[] = [];

function repo(files: Readonly<Record<string, string>>): {
  readonly root: string;
  readonly list: readonly string[];
} {
  const root = mkdtempSync(path.join(tmpdir(), "permdock-suppression-"));
  roots.push(root);
  const list: string[] = [];
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    writeFileSync(path.join(root, file), text);
    list.push(file);
  }
  return { root, list };
}

function cleanUp(): void {
  for (const root of roots.splice(0)) {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("suppression scanner findings", () => {
  afterEach(cleanUp);

  it("rejects unexplained lint disables, @ts-ignore and source @ts-expect-error", () => {
    const { root, list } = repo({
      "packages/permdock/src/a.ts": [
        "// oxlint-disable-next-line no-console",
        "const x = 1;",
        "// @ts-ignore",
        "// @ts-expect-error hidden bug",
      ].join("\n"),
    });
    const scan = scanSuppressions(root, list);
    expect(scan.findings.map((finding) => finding.kind)).toStrictEqual([
      "unexplained-disable",
      "banned-ts-directive",
      "src-ts-expect-error",
    ]);
    expect(scan.counts.srcLintDisables).toBe(1);
    expect(scan.counts.srcTsExpectErrors).toBe(1);
  });

  it("accepts explained lint disables and test @ts-expect-error assertions", () => {
    const { root, list } = repo({
      "packages/permdock/src/a.ts": [
        "// oxlint-disable-next-line no-console -- one hint in development",
        "const a = 1;",
        "// Each item waits for the previous read.",
        "// oxlint-disable-next-line no-await-in-loop",
        "const b = 2;",
      ].join("\n"),
      "packages/permdock/tests/core/a.test-d.ts":
        "// @ts-expect-error string keys are rejected\nconst c = 3;\n",
      "apps/examples/tanstack-start/src/routeTree.gen.ts":
        "/* eslint-disable */\n// @ts-nocheck\n",
    });
    const scan = scanSuppressions(root, list);
    expect(scan.findings).toStrictEqual([]);
    expect(scan.counts).toStrictEqual({
      srcLintDisables: 2,
      testLintDisables: 0,
      scriptLintDisables: 0,
      appLintDisables: 0,
      srcTsExpectErrors: 0,
      testTsExpectErrors: 1,
    });
  });
});

describe("suppression budget comparison", () => {
  it("fails when counts grow and reports when the ratchet can tighten", () => {
    const budget: SuppressionCounts = {
      srcLintDisables: 5,
      testLintDisables: 3,
      scriptLintDisables: 1,
      appLintDisables: 0,
      srcTsExpectErrors: 0,
      testTsExpectErrors: 10,
    };
    expect(
      compareBudget(
        { ...budget, srcLintDisables: 6, testLintDisables: 2 },
        budget,
      ),
    ).toStrictEqual({
      exceeded: ["srcLintDisables grew from 5 to 6"],
      lowered: ["testLintDisables dropped from 3 to 2"],
    });
  });
});
