import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

import { run } from "../../src/cli/core/run.ts";
import { project, removeProjects } from "./doctor-kit.ts";
import { jsonData, jsonError } from "./envelope.ts";

const FIXTURE = join(import.meta.dirname, "fixtures/mini-app");
const POLICY = join(FIXTURE, "src/policy.ts");
const PERMISSIONS = join(FIXTURE, "src/permissions.ts");

function permit(action: string) {
  return {
    effect: "permit",
    principal: { op: "in", entity: { type: "Role", id: "member" } },
    action: { op: "==", entity: { type: "Action", id: action } },
    resource: { op: "All" },
    conditions: [],
  };
}

function policies(...actions: readonly string[]): string {
  return project({
    "permdock.config.ts": `export default { policy: ${JSON.stringify(POLICY)}, permissions: ${JSON.stringify(PERMISSIONS)} };\n`,
    "policies.json": JSON.stringify({
      staticPolicies: Object.fromEntries(
        actions.map((action, index) => [`p${String(index)}`, permit(action)]),
      ),
      templates: {},
      templateLinks: [],
    }),
  });
}

describe("cedar commands through run", () => {
  afterAll(removeProjects);

  it("check exits 1 when Cedar permits what PermDock denies", async () => {
    const cwd = policies("post.read", "post.publish");
    const args = ["cedar", "check", "--cedar", "policies.json", "--cwd", cwd];
    const text = await run(args);
    expect(text.code).toBe(1);
    expect(text.stdout).toContain(
      "error p1: denied: permits 'post.publish' to member; PermDock denies it",
    );
    const json = await run([...args, "--json"]);
    expect(jsonData(json.stdout)).toMatchObject({
      policies: 2,
      findings: [
        { policy: "p1", reason: "denied", permission: "post.publish" },
      ],
    });
  });

  it("check exits 1 on a warning only with --fail-on warning", async () => {
    const cwd = policies("post.delete");
    const args = ["cedar", "check", "--cedar", "policies.json", "--cwd", cwd];
    const text = await run(args);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain("warning p0: approval");
    expect((await run([...args, "--fail-on", "warning"])).code).toBe(1);
  });

  it("check asks for --cedar and refuses a file it cannot read", async () => {
    const cwd = policies();
    const missing = await run(["cedar", "check", "--json", "--cwd", cwd]);
    expect(missing.code).toBe(2);
    expect(jsonError(missing.stderr)).toMatchObject({
      reason: "input_required",
      data: { missing: ["--cedar"] },
    });
    writeFileSync(
      join(cwd, "text.cedar"),
      "permit(principal, action, resource);",
    );
    for (const file of ["absent.json", "text.cedar"]) {
      const result = await run([
        "cedar",
        "check",
        "--cedar",
        file,
        "--cwd",
        cwd,
      ]);
      expect(result.code).toBe(2);
    }
  });

  it("schema writes the file and --check finds it stale", async () => {
    const cwd = policies();
    const args = ["cedar", "schema", "--out", "cedar.json", "--cwd", cwd];
    expect((await run([...args, "--check"])).code).toBe(1);
    expect((await run(args)).code).toBe(0);
    expect((await run([...args, "--check"])).code).toBe(0);
    const schema: unknown = JSON.parse(
      readFileSync(join(cwd, "cedar.json"), "utf8"),
    );
    expect(schema).toMatchObject({ "": { entityTypes: { Post: {} } } });
    const other = await run([...args, "--namespace", "App", "--check"]);
    expect(other.code).toBe(1);
  });

  it("schema prints to stdout and refuses a bad namespace", async () => {
    const cwd = policies();
    const printed = await run(["cedar", "schema", "--cwd", cwd]);
    expect(JSON.parse(printed.stdout)).toMatchObject({
      "": { actions: { "post.read": {} } },
    });
    for (const namespace of ["1App", "App::__cedar", "App::"]) {
      const result = await run([
        "cedar",
        "schema",
        "--namespace",
        namespace,
        "--cwd",
        cwd,
      ]);
      expect(result.code).toBe(2);
    }
  });
});
