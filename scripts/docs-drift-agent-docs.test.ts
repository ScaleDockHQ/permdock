import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import {
  AGENT_MD_BUDGET_BYTES,
  ALWAYS_LOADED_GUIDANCE_BUDGET_BYTES,
  agentsBudgetDrift,
  agentsMdAuthoredBytes,
  alwaysLoadedBudgetDrift,
  alwaysLoadedGuidanceReport,
  brokenLinkDrift,
  missingPathDrift,
  pnpmBuiltins,
  shadowedScriptDrift,
  shadowedScripts,
  sourceMapCountDrift,
  unknownScriptDrift,
  vendoredSkillAgentsDrift,
} from "./docs-drift-agent-docs.ts";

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

function cleanUp(): void {
  for (const root of roots.splice(0)) {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("pnpm built-ins that shadow a script", () => {
  afterEach(cleanUp);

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
    const help = "Commands:\n  doctor  Run diagnostics\n  test  Runs a test\n";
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
  afterEach(cleanUp);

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
    const root = repo({ "AGENTS.md": "`ore/time.ts` and `packages/gone/`.\n" });
    expect(missingPathDrift(root, files)).toStrictEqual([
      "AGENTS.md:1 names ore/time.ts, which does not exist",
      "AGENTS.md:1 names packages/gone/, which does not exist",
    ]);
  });

  it("skips the block that Turborepo writes and re-adds", () => {
    const root = repo({
      "AGENTS.md":
        "<!-- BEGIN:turborepo-agent-rules -->\n# This is NOT the Turborepo you know\nSee `crates/turborepo-cli/src/cli/agent_guidance.rs`.\n",
    });
    expect(missingPathDrift(root, files)).toStrictEqual([]);
  });
});

describe("AGENTS.md byte budget", () => {
  afterEach(cleanUp);

  it("excludes the Turbo managed block from authored bytes and enforces the 6 KiB budget", () => {
    const under = "a".repeat(AGENT_MD_BUDGET_BYTES);
    const managed = `\n<!-- BEGIN:turborepo-agent-rules -->\n${"b".repeat(4000)}\n<!-- END:turborepo-agent-rules -->\n`;
    const okRoot = repo({ "AGENTS.md": `${under}${managed}` });
    expect(agentsMdAuthoredBytes(okRoot)).toBe(AGENT_MD_BUDGET_BYTES + 1);
    expect(agentsBudgetDrift(okRoot)).toStrictEqual([
      `AGENTS.md authored text is ${String(AGENT_MD_BUDGET_BYTES + 1)} bytes, over the ${String(AGENT_MD_BUDGET_BYTES)}-byte budget (excluding the Turbo managed block)`,
    ]);

    const exactRoot = repo({
      "AGENTS.md": `${"a".repeat(AGENT_MD_BUDGET_BYTES)}<!-- BEGIN:turborepo-agent-rules -->\n${"b".repeat(4000)}`,
    });
    expect(agentsBudgetDrift(exactRoot)).toStrictEqual([]);
  });
});

describe("always-loaded guidance report and ceiling", () => {
  afterEach(cleanUp);

  it("reports always-on rules and any vendored skill AGENTS.md files", () => {
    const root = repo({
      "AGENTS.md": "hello",
      ".agents/rules/always.mdc":
        "---\ndescription: test\nalwaysApply: true\n---\nbody\n",
      ".agents/rules/scoped.mdc":
        "---\ndescription: test\nglobs: src/**\nalwaysApply: false\n---\nbody\n",
      ".agents/skills/demo/AGENTS.md": "vendored",
    });
    const report = alwaysLoadedGuidanceReport(root);
    expect(report.agentsMdAuthoredBytes).toBe(5);
    expect(report.alwaysApplyRules.map((entry) => entry.file)).toStrictEqual([
      ".agents/rules/always.mdc",
    ]);
    expect(report.vendoredSkillAgentsBytes).toBe(8);
    expect(report.totalBytes).toBe(
      5 + report.alwaysApplyRuleBytes + report.vendoredSkillAgentsBytes,
    );
    expect(vendoredSkillAgentsDrift(root)).toStrictEqual([
      ".agents/skills/demo/AGENTS.md auto-loads in Cursor; rename it to FULL_GUIDE.md and update its SKILL.md link",
    ]);

    rmSync(path.join(root, ".agents/skills/demo/AGENTS.md"));
    writeFileSync(
      path.join(root, ".agents/skills/demo/FULL_GUIDE.md"),
      "vendored",
    );
    expect(vendoredSkillAgentsDrift(root)).toStrictEqual([]);
    const clean = alwaysLoadedGuidanceReport(root);
    expect(clean.vendoredSkillAgentsBytes).toBe(0);
    expect(clean.totalBytes).toBe(5 + clean.alwaysApplyRuleBytes);
  });
});

describe("always-loaded guidance ceiling", () => {
  afterEach(cleanUp);

  it("enforces the 10 KiB total always-loaded guidance ceiling", () => {
    const ruleBody = "---\ndescription: test\nalwaysApply: true\n---\n";
    const ruleBytes = Buffer.byteLength(ruleBody, "utf8");
    const exactRoot = repo({
      "AGENTS.md": "a".repeat(ALWAYS_LOADED_GUIDANCE_BUDGET_BYTES - ruleBytes),
      ".agents/rules/always.mdc": ruleBody,
    });
    expect(alwaysLoadedBudgetDrift(exactRoot)).toStrictEqual([]);

    const overRoot = repo({
      "AGENTS.md": "a".repeat(
        ALWAYS_LOADED_GUIDANCE_BUDGET_BYTES - ruleBytes + 1,
      ),
      ".agents/rules/always.mdc": ruleBody,
    });
    expect(alwaysLoadedBudgetDrift(overRoot)).toStrictEqual([
      `always-loaded guidance is ${String(ALWAYS_LOADED_GUIDANCE_BUDGET_BYTES + 1)} bytes, over the ${String(ALWAYS_LOADED_GUIDANCE_BUDGET_BYTES)}-byte budget (AGENTS.md ${String(ALWAYS_LOADED_GUIDANCE_BUDGET_BYTES - ruleBytes + 1)}, always-on rules ${String(ruleBytes)}, vendored skill AGENTS.md 0)`,
    ]);
  });
});

describe("markdown links and root scripts in agent guides", () => {
  afterEach(cleanUp);

  it("flags broken relative links and ignores valid files and external URLs", () => {
    const root = repo({
      "AGENTS.md":
        "See [ok](./docs/agents/guide.md#section), [ext](https://example.com), [site](/docs/cli), [bad](./docs/agents/missing.md).\n",
      "docs/agents/guide.md": "# Guide\n",
    });
    expect(brokenLinkDrift(root)).toStrictEqual([
      "AGENTS.md:1 links to ./docs/agents/missing.md, which does not exist",
    ]);
  });

  it("flags pnpm run <script> references missing from root package.json", () => {
    const root = repo({
      "package.json": JSON.stringify({
        scripts: { check: "echo", "agent:check": "echo" },
      }),
      "AGENTS.md": "Run `pnpm run agent:check` and `pnpm run nonexistent`.\n",
    });
    expect(unknownScriptDrift(root)).toStrictEqual([
      "AGENTS.md:1 documents pnpm run nonexistent, which is not in root package.json scripts",
    ]);
  });
});

describe("the folder count in the source map", () => {
  afterEach(cleanUp);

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
