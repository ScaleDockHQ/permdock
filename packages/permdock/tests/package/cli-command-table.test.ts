import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { parseSync } from "oxc-parser";
import { describe, expect, it } from "vitest";

/**
 * `core/manifest.ts` is the CLI command table: its dynamic imports reach every
 * command, `generate --watch` and the native keyring module. A module an app
 * bundles from `permdock/cli` must not reach it, or Turbopack and other
 * bundlers pull the whole CLI into the app. `DOCS_BASE` lives in
 * `core/docs-base.ts` for that reason.
 */
const ROOT = path.resolve(import.meta.dirname, "../..");
const TABLE = "src/cli/core/manifest.ts";
const LEAVES = [
  "src/cli/core/output.ts",
  "src/cli/core/docs-base.ts",
  // The in-memory RLS generator the docs playground route runs.
  "src/cli/rls-sql.ts",
] as const;

/** Relative specifiers a file loads, static and literal dynamic imports. */
function relativeSpecifiers(file: string, text: string): readonly string[] {
  const { module } = parseSync(file, text);
  const found: string[] = [];
  for (const entry of module.staticImports) {
    if (
      entry.entries.length === 0 ||
      entry.entries.some((item) => !item.isType)
    ) {
      found.push(entry.moduleRequest.value);
    }
  }
  for (const statement of module.staticExports) {
    for (const entry of statement.entries) {
      if (entry.moduleRequest !== null && !entry.isType) {
        found.push(entry.moduleRequest.value);
      }
    }
  }
  for (const entry of module.dynamicImports) {
    const quoted = text.slice(
      entry.moduleRequest.start,
      entry.moduleRequest.end,
    );
    const literal = /^["'`]([^"'`]+)["'`]$/u.exec(quoted);
    if (literal?.[1] !== undefined) {
      found.push(literal[1]);
    }
  }
  return found.filter((specifier) => specifier.startsWith("."));
}

/** Every source file `entry` reaches, by its path under the package. */
function reached(entry: string): ReadonlySet<string> {
  const seen = new Set<string>();
  const queue = [path.join(ROOT, entry)];
  while (queue.length > 0) {
    const file = queue.pop();
    if (file === undefined || seen.has(file)) {
      continue;
    }
    seen.add(file);
    for (const specifier of relativeSpecifiers(
      file,
      readFileSync(file, "utf8"),
    )) {
      const target = path.resolve(path.dirname(file), specifier);
      if (/\.tsx?$/u.test(target) && existsSync(target)) {
        queue.push(target);
      }
    }
  }
  return new Set([...seen].map((file) => path.relative(ROOT, file)));
}

describe("modules an app may bundle from permdock/cli", () => {
  it.each(LEAVES)("%s does not reach the command table", (entry) => {
    expect(reached(entry).has(TABLE)).toBe(false);
  });
});

describe("the permdock/cli/rls-sql entry a server route bundles", () => {
  // `files.ts` walks directories with paths Turbopack cannot scope, which made
  // it trace the whole project into the route; `pg.ts` loads the pg peer.
  it.each(["src/cli/files.ts", "src/cli/pg.ts"])(
    "does not reach %s",
    (module) => {
      expect(reached("src/cli/rls-sql.ts").has(module)).toBe(false);
    },
  );
});
