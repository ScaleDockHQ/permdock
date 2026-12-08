import { afterAll, describe, expect, it } from "vitest";

import { runRlsCheck } from "../../src/cli/rls/check.ts";
import { fakeSql } from "../fakes/sql.ts";
import { project, removeProjects } from "./doctor-kit.ts";

const POLICIES = `create table public.doc (id uuid primary key, org_id uuid not null);
create index doc_org_id_idx on public.doc (org_id);
create policy doc_old on public.doc for select to authenticated using (true);
drop policy doc_old on public.doc;
create policy doc_read on public.doc for select to authenticated
  using (org_id = any(array(select permdock.permitted_organization_ids('doc.read'))));
create policy doc_write on public.doc for insert to authenticated
  with check (org_id = any(array(select permdock.permitted_organization_ids('doc.create'))));
`;

describe("rls check against a database", () => {
  afterAll(removeProjects);

  it("creates each policy in its own rolled-back transaction and reports the Postgres error", async () => {
    const cwd = project({ "supabase/schemas/doc.sql": POLICIES });
    const sql = fakeSql((call) =>
      call.sql.includes("create policy doc_write")
        ? { code: "42883" }
        : undefined,
    );
    const result = await runRlsCheck({
      cwd,
      config: {},
      sql: [],
      json: false,
      db: "postgres://example.invalid/db",
      connect: sql.connect,
    });
    expect(result.code).toBe(1);
    const statements = sql.statements();
    expect(statements.filter((text) => text === "begin")).toHaveLength(2);
    expect(statements.filter((text) => text === "rollback")).toHaveLength(2);
    expect(statements.some((text) => text.includes("commit"))).toBe(false);
    expect(statements.some((text) => text.includes("doc_old"))).toBe(false);
    expect(statements).toContain(
      'drop policy if exists "doc_read" on "public"."doc"',
    );
    expect(sql.ended()).toBe(true);
    expect(result.data).toMatchObject({
      dryRun: {
        policies: 2,
        failures: [
          {
            name: "doc_write",
            table: "public.doc",
            file: "supabase/schemas/doc.sql",
            line: 7,
            code: "42883",
          },
        ],
      },
    });
    expect(result.output).toContain(
      "rls check: supabase/schemas/doc.sql:7 policy doc_write on public.doc: Postgres refused it (42883): SQLSTATE 42883",
    );
    expect(result.output.split("\n").at(-1)).toBe(
      "rls check: 1 file(s), 1 error(s), 0 warning(s); 2 policies created against the database and rolled back, 1 refused",
    );
  });

  it("sets a lock timeout so a busy table fails the check instead of waiting", async () => {
    const cwd = project({ "supabase/schemas/doc.sql": POLICIES });
    const sql = fakeSql();
    const result = await runRlsCheck({
      cwd,
      config: {},
      sql: [],
      json: true,
      db: "postgres://example.invalid/db",
      connect: sql.connect,
    });
    expect(result.code).toBe(0);
    expect(sql.statements()).toContain("set local lock_timeout = '2s'");
    expect(JSON.parse(result.output)).toMatchObject({
      dryRun: { policies: 2, failures: [] },
    });
  });
});
