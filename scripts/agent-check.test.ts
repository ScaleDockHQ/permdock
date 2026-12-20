import path from "node:path";
import { describe, expect, it } from "vitest";

import { buildPlan, formatPlan } from "./agent-check.ts";

const ROOT = path.resolve(import.meta.dirname, "..");

describe("agent:check planner", () => {
  it("maps an MCP adapter change to permdock, its rules, example and selected tests", () => {
    const plan = buildPlan({
      repoRoot: ROOT,
      paths: ["packages/permdock/src/mcp/create.ts"],
      explicitPaths: true,
    });
    expect(plan.widened).toBe(false);
    expect(plan.workspaces).toStrictEqual(["permdock"]);
    expect(plan.guides).toContain(".agents/rules/naming-adapters.mdc");
    expect(plan.guides).toContain(".agents/rules/invariants.mdc");
    expect(plan.examples).toStrictEqual(["apps/examples/mcp-server"]);
    expect(plan.generatedOutputs).toContain(
      "packages/permdock/dist/** (pnpm build)",
    );
    expect(
      plan.unitSelection.files.some((file) => file.startsWith("tests/mcp/")),
    ).toBe(true);
    expect(plan.checks.some((check) => check.label === "size")).toBe(true);
  });

  it("widens selection when an unknown root or module-graph bypass file changes", () => {
    const plan = buildPlan({
      repoRoot: ROOT,
      paths: ["turbo.json", "mystery/file.ts"],
      explicitPaths: true,
    });
    expect(plan.widened).toBe(true);
    expect(plan.unitSelection.full).toBe(true);
    expect(plan.unitSelection.needsAuthzenVectors).toBe(true);
    expect(
      plan.checks.some((check) => check.label === "affected lint + typecheck"),
    ).toBe(true);
  });

  it("formats a readable plan including deferred CI checks and prerequisites", () => {
    const plan = buildPlan({
      repoRoot: ROOT,
      paths: ["AGENTS.md"],
      explicitPaths: true,
    });
    const rendered = formatPlan(plan);
    expect(rendered).toContain("Owning workspaces: <root>");
    expect(rendered).toContain("docs:drift");
    expect(rendered).toContain("Deferred to CI:");
    expect(rendered).toContain("Prerequisites:");
  });
});
