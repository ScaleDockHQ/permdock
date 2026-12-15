import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import {
  missingPathDrift,
  pnpmBuiltins,
  shadowedScriptDrift,
  shadowedScripts,
  sourceMapCountDrift,
} from "../../../../scripts/docs-drift-agent-docs.ts";

const roots: string[] = [];

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(path.join(tmpdir(), "permdock-drift-"));
  roots.push(root);
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    writeFileSync(path.join(root, file), text);
  }
  return root;
}

describe("agent guide drift", () => {
  afterEach(() => {
    for (const root of roots.splice(0)) {
      rmSync(root, { recursive: true, force: true });
    }
  });

  describe("pnpm built-ins that shadow a script", () => {
    it("reads command names and aliases from the help text", () => {
      const help = [
        "Commands:",
        "  doctor  Run diagnostics",
        "  test    Runs a package's test script [aliases: t, tst]",
        "",
        "Options:",
        "  -v, --version",
      ].join("\n");
      expect([...pnpmBuiltins(help)].toSorted()).toStrictEqual([
        "doctor",
        "t",
        "test",
        "tst",
      ]);
    });

    it("finds the root script that pnpm's own command replaces and leaves one it forwards", () => {
      const root = repo({
        "package.json": JSON.stringify({
          scripts: { doctor: "echo", test: "echo", verify: "echo" },
        }),
      });
      const help =
        "Commands:\n  doctor  Run diagnostics\n  test  Runs a test\n";
      expect(shadowedScripts(root, help)).toStrictEqual(["doctor"]);
    });

    it("flags pnpm <name> in an agent guide and accepts pnpm run <name>", () => {
      const root = repo({
        "AGENTS.md": "Run `pnpm doctor`.\nRun `pnpm run doctor`.\n",
        "README.md": "Run `pnpm test` and `pnpm doctor:fix`.\n",
      });
      expect(shadowedScriptDrift(root, ["doctor"])).toStrictEqual([
        "AGENTS.md:1 documents pnpm doctor, which runs pnpm's built-in; write pnpm run doctor",
      ]);
    });
  });

  describe("backticked paths in the guides", () => {
    const files = [
      "packages/permdock/src/core/time.ts",
      "apps/docs/content/docs/getting-started/naming.mdx",
    ];

    it("names a path that does not exist", () => {
      const root = repo({
        "AGENTS.md": "See `packages/permdock/src/core/renames.ts`.\n",
      });
      expect(missingPathDrift(root, files)).toStrictEqual([
        "AGENTS.md:1 names packages/permdock/src/core/renames.ts, which does not exist",
      ]);
    });

    it("accepts a whole-path suffix, a bare file name, an identifier and a build folder", () => {
      const root = repo({
        "AGENTS.md":
          "`core/time.ts`, `getting-started/naming.mdx`, `zod.ts`, `Date.now`, `dist/`, `packages/permdock/`.\n",
      });
      expect(missingPathDrift(root, files)).toStrictEqual([]);
    });

    it("rejects a suffix that stops mid-segment and a folder under a real root that is gone", () => {
      const root = repo({
        "AGENTS.md": "`ore/time.ts` and `packages/gone/`.\n",
      });
      expect(missingPathDrift(root, files)).toStrictEqual([
        "AGENTS.md:1 names ore/time.ts, which does not exist",
        "AGENTS.md:1 names packages/gone/, which does not exist",
      ]);
    });

    it("skips the block that Turborepo writes and re-adds", () => {
      const root = repo({
        "AGENTS.md":
          "# This is NOT the Turborepo you know\nSee `crates/turborepo-cli/src/cli/agent_guidance.rs`.\n",
      });
      expect(missingPathDrift(root, files)).toStrictEqual([]);
    });
  });

  describe("the folder count in the source map", () => {
    it("compares the stated count with the folders under src", () => {
      const root = repo({
        ".agents/rules/source-map.mdc":
          "`packages/permdock/src` has 3 folders.\n",
        "packages/permdock/src/core/a.ts": "",
        "packages/permdock/src/cli/a.ts": "",
      });
      expect(sourceMapCountDrift(root)).toStrictEqual([
        ".agents/rules/source-map.mdc says packages/permdock/src has 3 folders; it has 2",
      ]);
    });
  });
});
