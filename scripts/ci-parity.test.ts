import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

import { needsAuthzenVectors } from "./select-tests.ts";

const ROOT = path.resolve(import.meta.dirname, "..");

function extractTurboTasks(command: string): readonly string[] {
  const match = /\bturbo run\s+([^&|;]+)/u.exec(command);
  if (match?.[1] === undefined) {
    return [];
  }
  return match[1]
    .trim()
    .split(/\s+/u)
    .filter((token) => !token.startsWith("-") && !token.startsWith("$"));
}

describe("pre-push and verify.yml static parity", () => {
  it("keeps check:affected, lefthook pre-push and verify.yml static tasks aligned", () => {
    // SAFETY: root package.json is the repository manifest
    const pkg = JSON.parse(
      readFileSync(path.join(ROOT, "package.json"), "utf8"),
    ) as { readonly scripts: Readonly<Record<string, string>> };
    const lefthook = readFileSync(path.join(ROOT, "lefthook.yml"), "utf8");
    const verify = readFileSync(
      path.join(ROOT, ".github/workflows/verify.yml"),
      "utf8",
    );

    const affectedTasks = extractTurboTasks(
      pkg.scripts["check:affected"] ?? "",
    );
    const prePushMatch = /turbo run\s+[^\n]+/u.exec(lefthook);
    const prePushTasks = extractTurboTasks(prePushMatch?.[0] ?? "");

    expect(affectedTasks).toStrictEqual(prePushTasks);

    for (const required of [
      "lint",
      "typecheck",
      "typecheck:tooling",
      "test:scripts",
      "gen:check",
      "openapi:check",
      "suppressions:check",
      "size",
      "knip",
      "docs:drift",
      "audit:high",
    ]) {
      expect(affectedTasks).toContain(required);
      expect(verify).toContain(required);
    }
  });
});

describe("selected unit AuthZEN vector parity", () => {
  it("ensures selected unit runs request AuthZEN vectors when full or authzen-related", () => {
    expect(needsAuthzenVectors("unit", true, [], [])).toBe(true);
    expect(
      needsAuthzenVectors("unit", false, ["tests/testing/authzen.test.ts"], []),
    ).toBe(true);
    expect(
      needsAuthzenVectors("unit", false, ["tests/mcp/mcp.test.ts"], []),
    ).toBe(false);
    expect(needsAuthzenVectors("integration", true, [], [])).toBe(false);

    const selectScript = readFileSync(
      path.join(ROOT, "scripts/select-tests.ts"),
      "utf8",
    );
    expect(selectScript).toContain("authzen:vectors");
  });
});
