import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import { rlsGenerate } from "./rls-call.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "./fixtures/lookup-app");
const TMP = join(HERE, "../../tmp");

const temps: string[] = [];

function appCopy(policy?: string): string {
  mkdirSync(TMP, { recursive: true });
  const dir = mkdtempSync(join(TMP, "rls-lookup-"));
  temps.push(dir);
  cpSync(FIXTURE, dir, { recursive: true });
  if (policy !== undefined) {
    writeFileSync(join(dir, "src/policy.ts"), policy);
  }
  return dir;
}

async function generate(cwd: string) {
  const result = await rlsGenerate(["--target", "sql", "--out", "rls.sql"], {
    cwd,
  });
  let sql = "";
  try {
    sql = readFileSync(join(cwd, "rls.sql"), "utf8");
  } catch {
    sql = "";
  }
  return { code: result.code, sql, out: result.stdout + result.stderr };
}

function lookupView(sql: string): string {
  const start = sql.indexOf(
    'create or replace view "public"."customers_lookup"',
  );
  return start === -1 ? "" : sql.slice(start, sql.indexOf("\n\n", start));
}

describe("rls lookup grants", () => {
  afterEach(() => {
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("writes a lookup view with only the listed columns and no select policy for lookup", async () => {
    const { code, sql } = await generate(appCopy());
    expect(code).toBe(0);
    const view = lookupView(sql);
    expect(view).toContain("security_barrier = true");
    expect(view).toContain('"id"');
    expect(view).toContain('as "name"');
    // Columns no lookup grant lists never reach the view.
    expect(view).not.toContain('"email"');
    expect(view).not.toContain('"balance"');
    expect(view).toContain(`permitted_tenant_ids('customer.lookup`);
    expect(view).toContain(`"archived" = true`);
    expect(view).toContain(
      'grant select on table "public"."customers_lookup" to authenticated;',
    );
    expect(view).toContain("revoke all on table");
    expect(view).toContain("permdock:field-companion lookup of");
    // The lookup grant is seeded but adds no policy on the table.
    expect(sql).not.toMatch(/create policy[^;]*customer\.lookup/u);
    expect(sql).not.toMatch(/service_role/iu);
  });

  it("keeps the read grant's table policy and leaves lookup out of it", async () => {
    const { sql } = await generate(appCopy());
    expect(sql).toContain("'customer.lookup#1'");
    const policies = sql.slice(sql.indexOf("drop policy if exists"));
    expect(policies).toContain("permitted_tenant_ids('customer.read')");
    expect(policies).not.toContain("customer.lookup");
  });

  it("warns when a lookup allow lists no fields, which shows every column", async () => {
    const policy = `import { allow, definePolicy, role } from "permdock";
import { permissions } from "./permissions.ts";
const { customer } = permissions;
export const policy = definePolicy(permissions, {
  roles: [role("planner", [allow(customer.lookup)], { on: "tenant" })],
  scopes: { tenant: { key: "orgId" } },
  subject: () => null,
});
`;
    const { code, sql, out } = await generate(appCopy(policy));
    expect(code).toBe(0);
    expect(out).toContain("hold customer.lookup without fields");
    expect(lookupView(sql)).toContain('"balance"');
  });
});
