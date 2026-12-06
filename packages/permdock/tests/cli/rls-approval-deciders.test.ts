import { describe, expect, it } from "vitest";

import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { RlsApprovalsAdopt } from "../../src/cli/types.ts";

import { approvalsSql } from "../../src/cli/rls/approvals.ts";
import { parseSqlFile } from "../../src/cli/sql/ast.ts";

const ctx: RlsSqlContext = {
  dialect: "supabase",
  scopes: [{ name: "organization" }],
  tenantClaim: "tenant_id",
  gucPrefix: "app",
};

/** The edge view CentraKit keeps over its employees table. */
const lines = {
  table: "public.approval_reporting_lines",
  user: "user_id",
  manager: "manager_id",
  tenant: "organization_id",
};

const employee = {
  column: "employee_id",
  table: "public.employees",
  user: "user_id",
};

const deciders = {
  time_off: {
    table: "public.time_off_requests",
    requester: employee,
    tenant: "organization_id",
    resource: "leave",
  },
  expense_claim: {
    table: "public.expenses",
    requester: employee,
    tenant: "organization_id",
    resource: "expense",
    match: { kind: "claim" },
  },
  timesheet: {
    table: "public.timesheets",
    requester: employee,
    tenant: "organization_id",
    resource: "time-entry",
  },
};

function generated(
  approvals: Record<string, unknown>,
  delegations = true,
): string {
  // SAFETY: the tests pass invalid shapes on purpose; approvalsSql validates them.
  const given = { delegations, ...approvals } as RlsApprovalsAdopt;
  return approvalsSql(ctx, given, false) ?? "";
}

async function parsed(sql: string): Promise<number> {
  let count = 0;
  for (const match of sql.matchAll(
    /language sql[\s\S]*?as \$\$([\s\S]*?)\$\$;/gu,
  )) {
    await parseSqlFile(`${match[1] ?? ""};`);
    count += 1;
  }
  return count;
}

describe("rls.approvals.managers.rows on an edge table", () => {
  const rows = {
    ...lines,
    rows: {
      table: "public.employees",
      user: "user_id",
      tenant: "organization_id",
    },
  };

  it("writes the four row helpers over the edges", async () => {
    const sql = generated({ managers: rows }, false);
    for (const name of [
      'permdock_manages_row(p_row "public"."employees"."id"%type)',
      "permdock_managed_row_ids_in(p_tenant uuid)",
      "permdock_managed_row_ids()",
      "permdock_accessible_row_ids(p_permission text)",
    ]) {
      expect(sql).toContain(`create or replace function "permdock".${name}`);
    }
    const helpers = sql.slice(sql.indexOf("permdock_manages_row("));
    expect(helpers).toContain(
      'join "public"."approval_reporting_lines" m on m."manager_id" = d.id and m."organization_id" = d.tenant',
    );
    expect(helpers).toContain('not (m."user_id" = any (d.path))');
    expect(helpers).toContain("d.depth < 8");
    expect(helpers).toContain(
      'join down d on d.id = r."user_id" and d.tenant = r."organization_id"',
    );
    expect(await parsed(sql)).toBeGreaterThan(8);
  });

  it("keeps the caller's own rows out of the managed sets", () => {
    const sql = generated({ managers: rows }, false);
    const managed = sql.slice(
      sql.indexOf("permdock_managed_row_ids_in("),
      sql.indexOf("permdock_accessible_row_ids("),
    );
    expect(managed.match(/where r\."user_id" is distinct from/gu)).toHaveLength(
      2,
    );
  });

  it("refuses rows without a tenant when the edges have one", () => {
    expect(() =>
      generated({
        managers: {
          ...lines,
          rows: { table: "public.employees", user: "user_id" },
        },
      }),
    ).toThrow(/rows needs `tenant`/u);
    expect(() =>
      generated({
        managers: { ...lines, rows: { table: "public.employees" } },
      }),
    ).toThrow(/rows needs \{ table, user \}/u);
  });
});

describe("rls.approvals.deciders", () => {
  it("writes the decider pair better-supabase's blocks take", async () => {
    const sql = generated({ managers: lines, deciders });
    for (const name of ["time_off", "expense_claim", "timesheet"]) {
      expect(sql).toContain(
        `create or replace function "permdock".permdock_${name}_decides(p_id uuid)\nreturns boolean`,
      );
      expect(sql).toContain(
        `create or replace function "permdock".permdock_${name}_decides_many(p_ids uuid[])\nreturns uuid[]`,
      );
      expect(sql).toContain(
        `grant execute on function "permdock".permdock_${name}_decides_many(uuid[]) to authenticated;`,
      );
    }
    expect(await parsed(sql)).toBeGreaterThan(10);
  });

  it("asks the request approver set with the requester, tenant and resource", () => {
    const sql = generated({ managers: lines, deciders });
    expect(sql).toContain(
      `join "public"."employees" o on o."id" = t."employee_id"`,
    );
    expect(sql).toContain(
      `"permdock".permdock_request_approver_ids(o."user_id", t."organization_id"::uuid, 'leave'::text)`,
    );
    expect(sql).toContain(`and t."kind" = 'claim'`);
    expect(sql).toContain(
      `and t."organization_id"::uuid::text in (select m.id::text from "permdock".member_organization_ids() m(id))`,
    );
    expect(sql).toContain(
      `o."user_id" is distinct from (select "permdock".permdock_user_id())`,
    );
  });

  it("walks the set form down from the caller and the covers it holds", () => {
    const sql = generated({ managers: lines, deciders });
    const many = sql.slice(sql.indexOf("permdock_time_off_decides_many("));
    expect(many).toContain('join "permdock".approval_delegations d');
    expect(many).toContain("'leave'::text = any (d.resources)");
    expect(many).toContain("d.permissions is null");
    expect(many).toContain(
      "(d.tenant is null or d.tenant::text = r.tenant::text)",
    );
    expect(many).toContain('m."organization_id" = d.tenant');
    expect(many).toContain('not (m."user_id" = any (d.path))');
  });

  it("leaves covers out without delegations", () => {
    const sql = generated({ managers: lines, deciders }, false);
    expect(sql).not.toContain("approval_delegations");
    expect(sql).toContain(
      `permdock_request_approver_ids(o."user_id", t."organization_id"::uuid))`,
    );
  });

  it("refuses a decider it cannot write", () => {
    expect(() => generated({ deciders })).toThrow(
      /needs rls.approvals.managers/u,
    );
    expect(() =>
      generated({
        managers: lines,
        deciders: {
          leave: { table: "public.time_off_requests", requester: "user_id" },
        },
      }),
    ).toThrow(/deciders.leave needs `tenant`/u);
    expect(() =>
      generated({
        managers: lines,
        deciders: { "Time-Off": deciders.time_off },
      }),
    ).toThrow(/is not a snake_case name/u);
    expect(() =>
      generated({
        managers: lines,
        deciders: {
          leave: { ...deciders.time_off, requester: { column: "x" } },
        },
      }),
    ).toThrow(/needs `requester`/u);
    expect(() =>
      generated({
        managers: lines,
        deciders: { leave: { ...deciders.time_off, match: { kind: [] } } },
      }),
    ).toThrow(/has a `match`/u);
  });
});
