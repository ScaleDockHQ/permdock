import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { run } from "../../../src/cli/core/run.ts";

const WALK = (filter: string): string => `
create function app.manages_employee(p_employee uuid)
returns boolean
language sql
stable
as $$
  with recursive up as (
    select e.manager_employee_id as id from public.employees e where e.id = p_employee
    union all
    select e.manager_employee_id from up join public.employees e on e.id = up.id
  )
  select exists (select 1 from up join public.employees b on b.id = up.id where b.user_id = auth.uid()${filter})
$$;
grant execute on function app.manages_employee(uuid) to authenticated;

create policy leave_read on public.leave for select
  using (app.manages_employee(employee_id) or "app"."manages_employee"(approver_id));

create function app.leave_visible(p_employee uuid)
returns boolean
language sql
stable
as $$ select app.manages_employee(p_employee) $$;
`;

const dirs: string[] = [];

const EDGE_WALKS = `
create function app.manages_employee(p_employee uuid)
returns boolean
language sql
stable
as $$
  with recursive up as (
    select l.manager_id as id from public.employees e
    join public.reporting_edges l on l.user_id = e.user_id and l.organization_id = e.organization_id
    where e.id = p_employee
    union all
    select l.manager_id from up join public.reporting_edges l on l.user_id = up.id
  )
  select exists (select 1 from up where up.id = auth.uid())
$$;

create function app.approvers_of(p_requester uuid, p_organization uuid)
returns setof uuid
language sql
stable
as $$
  with recursive up as (
    select l.manager_id as id from public.reporting_edges l
    where l.user_id = p_requester and l.organization_id = p_organization
    union all
    select l.manager_id from up join public.reporting_edges l on l.user_id = up.id
  )
  select id from up
$$;

create function app.reports_of(p_organization uuid)
returns setof uuid
language sql
stable
as $$
  with recursive down as (
    select l.user_id as id from public.reporting_edges l
    where l.manager_id = auth.uid() and l.organization_id = p_organization
    union all
    select l.user_id from down join public.reporting_edges l on l.manager_id = down.id
  )
  select id from down
$$;

create policy leave_read on public.leave for select
  using (app.manages_employee(employee_id) or auth.uid() in (select app.approvers_of(requester_id, organization_id)));
`;

const EDGES = (rows: string): string => `export default {
  rls: {
    approvals: {
      managers: {
        table: "public.reporting_edges",
        user: "user_id",
        manager: "manager_id",
        tenant: "organization_id",${rows}
      },
    },
  },
};
`;

function project(sql: string, config?: string): string {
  const cwd = mkdtempSync(join(tmpdir(), "permdock-chain-"));
  dirs.push(cwd);
  mkdirSync(join(cwd, "supabase/schemas"), { recursive: true });
  writeFileSync(join(cwd, "supabase/schemas/app.sql"), sql);
  writeFileSync(
    join(cwd, "permdock.config.ts"),
    config ??
      `export default {
  rls: {
    approvals: {
      managers: {
        table: "public.employees",
        id: "id",
        reportsTo: "manager_employee_id",
        user: "user_id",
        tenant: "organization_id",
        active: { status: "status", inactive: ["ended"] },
      },
    },
  },
};
`,
  );
  return cwd;
}

describe("codemod manager-chain", () => {
  afterEach(() => {
    for (const dir of dirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rewrites call sites to the generated helper and drops the definition", async () => {
    const cwd = project(WALK(" and b.status <> 'ended'"));
    const result = await run(["codemod", "manager-chain", "--force"], { cwd });
    expect(result.code).toBe(0);
    expect(result.stdout).toContain(
      "app.manages_employee -> permdock.permdock_manages_row",
    );
    const text = readFileSync(join(cwd, "supabase/schemas/app.sql"), "utf8");
    expect(text).not.toContain("create function app.manages_employee");
    expect(text).not.toContain(
      "grant execute on function app.manages_employee",
    );
    expect(text).toContain(
      "using (permdock.permdock_manages_row(employee_id) or permdock.permdock_manages_row(approver_id))",
    );
    expect(text).toContain(
      "as $$ select permdock.permdock_manages_row(p_employee) $$",
    );
  });

  it("keeps a walk whose status filter differs from active", async () => {
    const sql = WALK(" and b.status <> 'left'");
    const cwd = project(sql);
    const result = await run(
      ["codemod", "manager-chain", "--force", "--json"],
      { cwd },
    );
    expect(JSON.parse(result.stdout).data).toStrictEqual({
      replaced: [],
      kept: [
        {
          name: "app.manages_employee",
          reason:
            "filters status <> 'left', which rls.approvals.managers.active does not state",
        },
      ],
      files: [],
    });
    expect(readFileSync(join(cwd, "supabase/schemas/app.sql"), "utf8")).toBe(
      sql,
    );
  });

  it("keeps a walk that reads an end date active does not state, and the reverse", async () => {
    const dated = WALK(
      " and b.status <> 'ended' and (b.ends_on is null or b.ends_on >= current_date)",
    );
    const kept = async (sql: string, config?: string): Promise<unknown> => {
      const result = await run(
        ["codemod", "manager-chain", "--force", "--json"],
        { cwd: project(sql, config) },
      );
      return JSON.parse(result.stdout).data.kept;
    };
    expect(await kept(dated)).toStrictEqual([
      {
        name: "app.manages_employee",
        reason:
          "compares a date with current_date, and rls.approvals.managers.active sets no endsOn",
      },
    ]);
    const withEnd = `export default {
  rls: {
    approvals: {
      managers: {
        table: "public.employees",
        id: "id",
        reportsTo: "manager_employee_id",
        user: "user_id",
        tenant: "organization_id",
        active: { status: "status", inactive: ["ended"], endsOn: "ends_on" },
      },
    },
  },
};
`;
    expect(await kept(dated, withEnd)).toStrictEqual([]);
    expect(await kept(WALK(" and b.status <> 'ended'"), withEnd)).toStrictEqual(
      [
        {
          name: "app.manages_employee",
          reason:
            "does not read ends_on, which rls.approvals.managers.active.endsOn names",
        },
      ],
    );
  });

  it("matches walks of an edge table, and row walks only with rows", async () => {
    const withRows = project(
      EDGE_WALKS,
      EDGES(`
        rows: { table: "public.employees", user: "user_id", tenant: "organization_id" },`),
    );
    const result = await run(
      ["codemod", "manager-chain", "--force", "--json"],
      { cwd: withRows },
    );
    expect(JSON.parse(result.stdout).data).toStrictEqual({
      replaced: [
        { from: "app.manages_employee", to: "permdock.permdock_manages_row" },
        {
          from: "app.approvers_of",
          to: "permdock.permdock_request_approver_ids",
        },
        { from: "app.reports_of", to: "permdock.permdock_managed_user_ids" },
      ],
      kept: [],
      files: ["supabase/schemas/app.sql"],
    });
    const text = readFileSync(
      join(withRows, "supabase/schemas/app.sql"),
      "utf8",
    );
    expect(text).toContain(
      "using (permdock.permdock_manages_row(employee_id) or auth.uid() in (select permdock.permdock_request_approver_ids(requester_id, organization_id)))",
    );

    const withoutRows = project(EDGE_WALKS, EDGES(""));
    const kept = await run(["codemod", "manager-chain", "--force", "--json"], {
      cwd: withoutRows,
    });
    expect(JSON.parse(kept.stdout).data.kept).toStrictEqual([
      {
        name: "app.manages_employee",
        reason: "answers for a row, and rls.approvals.managers has no rows",
      },
    ]);
  });

  it("keeps an edge walk with its own status filter", async () => {
    const sql = EDGE_WALKS.replace(
      "where l.user_id = p_requester and",
      "where l.status <> 'ended' and l.user_id = p_requester and",
    );
    const cwd = project(sql, EDGES(""));
    const result = await run(
      ["codemod", "manager-chain", "--force", "--json"],
      { cwd },
    );
    expect(JSON.parse(result.stdout).data.kept).toContainEqual({
      name: "app.approvers_of",
      reason:
        "filters status <> 'ended', and with the edge form the edge table decides who reports to whom",
    });
  });
});
