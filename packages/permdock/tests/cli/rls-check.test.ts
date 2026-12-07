import { afterAll, describe, expect, it } from "vitest";

import { runRlsCheck } from "../../src/cli/rls/check.ts";
import { project, removeProjects } from "./doctor-kit.ts";

describe("rls check", () => {
  afterAll(removeProjects);

  const BAD = `create table public.doc (id uuid primary key, org_id uuid not null);
create policy doc_read on public.doc for select to authenticated
  using (org_id in (select permdock.permitted_organization_ids('doc.read'))
    and (auth.jwt() -> 'user_metadata' ->> 'team') is not null);
create policy doc_write on public.doc for insert to authenticated using (true);
`;
  const GOOD = `create table public.doc (id uuid primary key, org_id uuid not null);
create index doc_org_id_idx on public.doc (org_id);
create policy doc_read on public.doc for select to authenticated
  using (org_id = any(array(select permdock.permitted_organization_ids('doc.read'))));
create policy doc_write on public.doc for insert to authenticated
  with check (org_id = any(array(select permdock.permitted_organization_ids('doc.create'))));
`;

  it("reports the policy rules without a database and exits 1 on an error", async () => {
    const cwd = project({
      "db/policies.sql": BAD,
      "supabase/schemas/ok.sql": GOOD,
    });
    const result = await runRlsCheck({
      cwd,
      config: {},
      sql: ["db"],
      json: false,
    });
    expect(result.code).toBe(1);
    expect(
      result.findings?.map((item) => [item.code, item.file, item.line]),
    ).toStrictEqual([
      ["PD047", "db/policies.sql", 4],
      ["PD051", "db/policies.sql", 2],
      ["PD146", "db/policies.sql", 3],
      ["PD147", "db/policies.sql", 2],
      ["PD148", "db/policies.sql", 5],
    ]);
    expect(result.output.split("\n").at(-1)).toBe(
      "rls check: 1 file(s), 1 error(s), 4 warning(s)",
    );
  });

  it("passes the array form with its index, reading the migration and schema folders by default", async () => {
    const cwd = project({ "supabase/schemas/doc.sql": GOOD });
    const result = await runRlsCheck({ cwd, config: {}, sql: [], json: true });
    expect(result.code).toBe(0);
    expect(JSON.parse(result.output)).toStrictEqual({
      files: 1,
      findings: [],
      errors: 0,
      warnings: 0,
    });
  });

  it("refuses a path that does not exist", async () => {
    const result = await runRlsCheck({
      cwd: project({}),
      config: {},
      sql: ["nowhere"],
      json: false,
    });
    expect(result).toStrictEqual({
      code: 2,
      output: "rls check --sql: nowhere does not exist",
    });
  });
});
