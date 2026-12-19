import { describe, expect, it } from "vitest";

import type { DoctorInput } from "../../src/cli/shared/doctor-types.ts";
import type { RlsSqlContext } from "../../src/cli/sql/context.ts";
import type { PermDockConfig, RlsApprovalsAdopt } from "../../src/cli/types.ts";

import { pd163 } from "../../src/cli/doctor/decider-chain.ts";
import { approvalsSql } from "../../src/cli/rls/approvals.ts";
import { parseSqlFile } from "../../src/cli/sql/ast.ts";
import { MAX_MANAGER_LEVELS, manager } from "../../src/core/approvers.ts";

const ctx: RlsSqlContext = {
  dialect: "supabase",
  scopes: [{ name: "organization" }],
  tenantClaim: "tenant_id",
  gucPrefix: "app",
};

const chain = {
  table: "public.staff",
  reportsTo: "reports_to",
  user: "user_id",
  tenant: "organization_id",
};

const requester = {
  column: "staff_id",
  table: "public.staff",
  user: "user_id",
};

const expense = {
  table: "public.expenses",
  requester,
  tenant: "organization_id",
  resource: "expense",
  permission: { key: "expense.approve" },
};

function generated(approvals: Record<string, unknown>): string {
  // SAFETY: the tests pass invalid shapes on purpose; approvalsSql validates them.
  const given = { delegations: true, ...approvals } as RlsApprovalsAdopt;
  return approvalsSql(ctx, given, false) ?? "";
}

describe("manager({ levels })", () => {
  it("shares its bound with the generated walks", () => {
    expect(MAX_MANAGER_LEVELS).toBe(32);
    expect(manager({ levels: 32 })).toStrictEqual({
      kind: "manager",
      levels: 32,
    });
    expect(() => manager({ levels: 33 })).toThrow(/1 to 32/u);
    const rows = generated({ managers: { chain } });
    expect(rows).toContain("least(p_depth, 32)");
    expect(rows).toContain("p_levels not between 1 and 32");
    const edges = generated({
      managers: {
        table: "public.edges",
        user: "u",
        manager: "m",
        tenant: "organization_id",
      },
    });
    expect(edges).toContain("least(p_levels, 32)");
    expect(edges).toContain("p_levels between 1 and 32");
  });

  it("keeps the walks that name no depth at 8", () => {
    const sql = generated({ managers: { chain }, deciders: { expense } });
    expect(sql).toContain("permdock_chain_managers");
    expect(sql).toContain(
      '"permdock".permdock_chain_managers(p_requester, p_tenant, 8)',
    );
  });
});

describe("rls.approvals.managers.chain", () => {
  it("writes the user helpers, the row helpers and the deciders over one table", async () => {
    const sql = generated({ managers: { chain }, deciders: { expense } });
    for (const name of [
      "permdock_manages_row",
      "permdock_managed_row_ids_in",
      "permdock_managed_row_ids",
      "permdock_accessible_row_ids",
      "permdock_managed_user_ids",
      "permdock_request_approver_ids",
      "permdock_expense_decides_many",
    ]) {
      expect(sql.includes(`"permdock".${name}(`)).toBe(true);
    }
    for (const body of sql.matchAll(
      /language sql[\s\S]*?as \$\$([\s\S]*?)\$\$;/gu,
    )) {
      await parseSqlFile(`${body[1] ?? ""};`);
    }
  });

  it("passes an inactive row on in the row helpers, as the decider does", () => {
    const active = { status: "status", inactive: ["left"] };
    const sql = generated({ managers: { chain: { ...chain, active } } });
    const helpers = sql.slice(sql.indexOf("permdock_manages_row("));
    // The manager row's own status is read at the end of the walk, on the row
    // that belongs to the caller, and not as a step of it.
    expect(helpers).toContain(
      `where b."user_id" = (select "permdock".permdock_user_id()) and (b."status" is null or b."status" not in ('left'))`,
    );
    // The walk itself is not narrowed by it.
    expect(helpers.slice(0, helpers.indexOf("select coalesce("))).not.toContain(
      "status",
    );
  });

  it("takes the chain's depth, and a decider's own depth over it", () => {
    const sql = generated({
      managers: { chain: { ...chain, depth: 12 } },
      deciders: { expense, long: { ...expense, depth: 20 } },
    });
    expect(sql).toContain("permdock_chain_managers(p_requester, p_tenant, 12)");
    expect(sql).toContain("where u.depth < 20");
    expect(sql).toContain("where u.depth < 12");
  });

  it("refuses a chain it cannot walk", () => {
    expect(() => generated({ managers: { chain: { table: "t" } } })).toThrow(
      /managers\.chain needs \{ table, reportsTo, user \}/u,
    );
    expect(() =>
      generated({ managers: { chain, table: "public.edges" } }),
    ).toThrow(/not table beside it/u);
    expect(() =>
      generated({
        managers: { chain: { table: "t", reportsTo: "r", user: "u" } },
      }),
    ).toThrow(/needs `tenant`/u);
    expect(() =>
      generated({ managers: { chain: { ...chain, depth: 33 } } }),
    ).toThrow(/depth must be a whole number from 1 to 32/u);
    expect(() =>
      generated({
        managers: { chain: { ...chain, active: { status: "status" } } },
      }),
    ).toThrow(/active needs/u);
  });

  it("accepts a decider depth only where a chain is walked", () => {
    expect(() =>
      generated({
        managers: {
          table: "public.edges",
          user: "u",
          manager: "m",
          tenant: "o",
        },
        deciders: { expense: { ...expense, depth: 20 } },
      }),
    ).toThrow(/sets `depth` without `chain`/u);
    expect(() =>
      generated({
        managers: { chain },
        deciders: { expense: { ...expense, depth: 33 } },
      }),
    ).toThrow(/depth` that is not a whole number from 1 to 32/u);
  });

  it("starts from the requester's user when the request points at another table", () => {
    const sql = generated({
      managers: { chain },
      deciders: {
        claim: {
          table: "public.claims",
          requester: {
            column: "employee_id",
            table: "public.employees",
            user: "user_id",
          },
          tenant: "organization_id",
        },
      },
    });
    expect(sql).toContain(
      'join "public"."staff" s on s."user_id" = r.requester',
    );
  });
});

describe("decider permission", () => {
  it("counts a cover that lists the permission, and one without a list", () => {
    const sql = generated({ managers: { chain }, deciders: { expense } });
    expect(sql).toContain(
      `(d.permissions is null or 'expense.approve' = any (d.permissions))`,
    );
    expect(sql).toContain("permdock_request_approver_ids_by_permission");
  });

  it("counts only covers without a list when it names no permission", () => {
    const { permission: _unused, ...unmapped } = expense;
    const sql = generated({ managers: { chain }, deciders: { unmapped } });
    expect(sql).toContain("and d.permissions is null");
    expect(sql).not.toContain("permdock_request_approver_ids_by_permission");
    expect(sql).not.toContain("any (d.permissions)) and (d.resources");
  });

  it("maps the permission for the edge deciders and for permdock_is_approver", () => {
    const sql = generated({
      managers: {
        table: "public.edges",
        user: "u",
        manager: "m",
        tenant: "organization_id",
      },
      deciders: { expense },
    });
    expect(sql).toContain(
      'permdock_request_approver_ids_by_permission(o."user_id"',
    );
    expect(sql).toContain("permdock_is_approver_by_permission(");
    expect(sql).toContain("or v_user = p_requester then");
  });

  it("refuses something that is not a permission reference", () => {
    expect(() =>
      generated({
        managers: { chain },
        deciders: { expense: { ...expense, permission: "expense.approve" } },
      }),
    ).toThrow(/`permission` that is not a permission reference/u);
  });
});

describe("PD163", () => {
  it("reports a decider that sets its own chain", () => {
    const config: PermDockConfig = {
      rls: {
        approvals: {
          managers: { chain },
          // SAFETY: the config is checked by the generator, not by this test.
          deciders: { old: { ...expense, chain }, current: expense } as never,
        },
      },
    };
    // SAFETY: pd163 reads only `config` of the input.
    const check = (given: PermDockConfig): ReturnType<typeof pd163> =>
      pd163({ config: given } as DoctorInput);
    expect(check(config)).toMatchObject([
      {
        code: "PD163",
        severity: "error",
        target: "rls.approvals.deciders.old.chain",
      },
    ]);
    expect(check({})).toStrictEqual([]);
    expect(check({ rls: { approvals: true } })).toStrictEqual([]);
  });
});
