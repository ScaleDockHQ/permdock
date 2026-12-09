import { createHash } from "node:crypto";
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

/** An edge view an app keeps over its employees table. */
const lines = {
  table: "public.reporting_edges",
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

/**
 * The SHA-256 of the deciders above. Re-recorded when
 * `permdock_approver_request_ids` began to read a request's `permission` and
 * `permdock_approver_for_ids` gained its `p_permission` form; the decider
 * functions themselves are as written before `chain` existed.
 */
const GOLDEN_SHA256 =
  "653ea4b259887b186489c2ab542d8fba6c5c465c17f03ff99b45a9d87fb85f40";

/**
 * The SHA-256 of a `chain` decider without `active`. Re-recorded with the
 * golden above; the `chain` decider's own functions are as 0.44.0 wrote them.
 */
const CHAIN_SHA256 =
  "d8016cee8088823147dd671a60a86e1d7c8f9f65012d245248cb7e4c1a791d58";

/**
 * The SHA-256 of self-referencing managers with a status filter, re-recorded
 * with the goldens above; its row helpers are as 0.44.0 wrote it.
 */
const ROWS_SHA256 =
  "bb4552e0108ea424a213359124bfe8526a3844975920da536ba9dee1148198ff";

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
      'join "public"."reporting_edges" m on m."manager_id" = d.id and m."organization_id" = d.tenant',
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

  const staff = {
    table: "public.staff",
    reportsTo: "reports_to",
    user: "user_id",
    tenant: "organization_id",
  };
  const fromStaff = {
    table: "public.absences",
    requester: { column: "staff_id", table: "public.staff", user: "user_id" },
    tenant: "organization_id",
    resource: "leave",
  };

  it("walks a chain of rows from the requester's own row when it sets chain", async () => {
    const sql = generated({
      managers: lines,
      deciders: { absence: { ...fromStaff, chain: staff } },
    });
    const many = sql.indexOf(
      'create or replace function "permdock".permdock_absence_decides_many(p_ids uuid[])',
    );
    const single = sql.indexOf(
      'create or replace function "permdock".permdock_absence_decides(p_id uuid)',
    );
    expect(many).toBeGreaterThan(-1);
    expect(single).toBeGreaterThan(many);
    expect(sql).toContain(
      'select coalesce(p_id = any ("permdock".permdock_absence_decides_many(array[p_id])), false)',
    );
    expect(sql).toContain(
      'join "public"."staff" b on b."id" = s."reports_to" and b."organization_id" = s."organization_id"',
    );
    expect(sql).toContain("where u.depth < 8");
    expect(sql).toContain('and b."user_id" is distinct from r.requester');
    expect(sql).not.toContain("permdock_request_approver_ids(o.");
    expect(await parsed(sql)).toBeGreaterThan(4);
  });

  /** The set form's walk, and the check after it that picks the deciders. */
  function walkAndCheck(sql: string): {
    readonly walk: string;
    readonly check: string;
  } {
    const start = sql.indexOf("up (req, id, depth, path) as (");
    const end = sql.indexOf("select coalesce(array_agg(r.id), '{}')", start);
    return { walk: sql.slice(start, end), check: sql.slice(end) };
  }

  it("walks as deep as depth says and passes an inactive manager on", () => {
    const sql = generated({
      managers: lines,
      deciders: {
        absence: {
          ...fromStaff,
          depth: 20,
          chain: { ...staff, active: { status: "status", inactive: ["left"] } },
        },
      },
    });
    const { walk, check } = walkAndCheck(sql);
    const inactive = `(b."status" is null or b."status" not in ('left'))`;
    expect(walk).toContain("where u.depth < 20");
    expect(walk).not.toContain(inactive);
    expect(check).toContain(`and b."user_id" is not null and ${inactive}`);
    expect(check.indexOf(inactive)).toBeLessThan(
      check.indexOf("approval_delegations"),
    );
  });

  it("ends a manager the day after endsOn, in the stated time zone", async () => {
    const chainOf = (active: Record<string, unknown>) =>
      generated({
        managers: lines,
        deciders: { absence: { ...fromStaff, chain: { ...staff, active } } },
      });
    const utc = chainOf({ endsOn: "ends_on" });
    expect(walkAndCheck(utc).check).toContain(
      `and b."user_id" is not null and (b."ends_on" is null or b."ends_on" >= (now() at time zone 'UTC')::date)`,
    );
    expect(utc).not.toContain('b."status"');
    const both = chainOf({
      status: "status",
      inactive: ["left"],
      endsOn: "ends_on",
      timeZone: "Europe/Amsterdam",
    });
    expect(walkAndCheck(both).check).toContain(
      `and b."user_id" is not null and (b."status" is null or b."status" not in ('left')) and (b."ends_on" is null or b."ends_on" >= (now() at time zone 'Europe/Amsterdam')::date)`,
    );
    expect(await parsed(both)).toBeGreaterThan(1);
  });

  it("reads endsOn in every walk of the self-referencing managers", () => {
    const sql = generated({
      managers: {
        ...staff,
        id: "id",
        active: { status: "status", inactive: ["left"], endsOn: "ends_on" },
      },
    });
    for (const alias of ["e", "b", "m", "r"]) {
      expect(sql).toContain(
        `and (${alias}."ends_on" is null or ${alias}."ends_on" >= (now() at time zone 'UTC')::date)`,
      );
    }
  });

  it("keeps the output of a chain without active, and of managers with a status list, byte for byte", () => {
    const hash = (sql: string): string =>
      createHash("sha256").update(sql).digest("hex");
    expect(
      hash(
        generated({
          managers: lines,
          deciders: { absence: { ...fromStaff, chain: staff, depth: 20 } },
        }),
      ),
    ).toBe(CHAIN_SHA256);
    expect(
      hash(
        generated({
          managers: {
            ...staff,
            id: "id",
            active: { status: "status", inactive: ["left"], active: ["on"] },
          },
        }),
      ),
    ).toBe(ROWS_SHA256);
  });

  it("leaves covers out of the chain walk without delegations", () => {
    const sql = generated(
      {
        managers: lines,
        deciders: { absence: { ...fromStaff, chain: staff } },
      },
      false,
    );
    expect(sql).not.toContain("approval_delegations");
  });

  it("keeps the output of entries without chain byte for byte", () => {
    const sql = generated({ managers: lines, deciders });
    expect(createHash("sha256").update(sql).digest("hex")).toBe(GOLDEN_SHA256);
  });

  it("refuses a chain or depth it cannot walk", () => {
    const one = (entry: Record<string, unknown>) => () =>
      generated({ managers: lines, deciders: { absence: entry } });
    expect(one({ ...fromStaff, requester: "user_id", chain: staff })).toThrow(
      /requester` must be \{ column, table: 'public.staff', user \}/u,
    );
    expect(
      one({ ...fromStaff, chain: { ...staff, table: "public.people" } }),
    ).toThrow(/pointing at that table's id/u);
    expect(
      one({ ...fromStaff, chain: { ...staff, tenant: undefined } }),
    ).toThrow(/needs `chain.tenant`/u);
    expect(one({ ...fromStaff, chain: { table: "public.staff" } })).toThrow(
      /has a `chain` that is not/u,
    );
    expect(one({ ...fromStaff, depth: 20 })).toThrow(
      /sets `depth` without `chain`/u,
    );
    for (const depth of [0, 33, 2.5, "20"]) {
      expect(one({ ...fromStaff, chain: staff, depth })).toThrow(
        /`depth` that is not a whole number from 1 to 32/u,
      );
    }
    const active = (value: unknown) =>
      one({ ...fromStaff, chain: { ...staff, active: value } });
    for (const value of [
      { status: "s" },
      { inactive: ["left"] },
      { status: "s", inactive: [] },
      { endsOn: "" },
      {},
      "status",
    ]) {
      expect(active(value)).toThrow(
        /deciders.absence.chain.active needs \{ status \}/u,
      );
    }
    expect(active({ endsOn: "ends_on", timeZone: "Mars/Olympus" })).toThrow(
      /chain.active.timeZone must be an IANA time zone/u,
    );
    expect(
      active({ status: "s", inactive: ["x"], timeZone: "Europe/Amsterdam" }),
    ).toThrow(/needs `endsOn`/u);
    expect(active({ endsOn: "ends_on", timeZone: "Asia/Tokyo" })).not.toThrow();
  });
});
