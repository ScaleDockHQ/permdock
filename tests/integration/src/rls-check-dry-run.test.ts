import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { runPipingDbUrl } from "./db-url.ts";
import { startPostgres } from "./support/postgres.ts";

const SETUP = `
create role authenticated nologin;
create table public.doc (id uuid primary key, org_id uuid not null);
create policy doc_read on public.doc for select to authenticated using (false);
`;

const FILES = `create policy doc_read on public.doc for select to authenticated
  using (org_id is not null);
create policy doc_write on public.doc for insert to authenticated
  with check (org_id = any(array(select permdock.permitted_organization_ids('doc.create'))));
create policy note_read on public.note for select to authenticated using (true);
`;

describe("rls check --db-url-stdin", () => {
  let db: Postgres | undefined;
  let dir = "";

  beforeAll(async () => {
    db = await startPostgres([SETUP]);
    dir = mkdtempSync(join(tmpdir(), "permdock-rls-check-"));
    mkdirSync(join(dir, "supabase/schemas"), { recursive: true });
    writeFileSync(join(dir, "supabase/schemas/doc.sql"), FILES);
    writeFileSync(join(dir, "permdock.config.ts"), "export default {};\n");
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
    rmSync(dir, { recursive: true, force: true });
  });

  it("reports what Postgres refuses per policy and leaves the database as it was", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const out: string[] = [];
    const result = await runPipingDbUrl(
      ["rls", "check", "--json", "--db-url", db.uri],
      {
        cwd: dir,
        io: {
          stdout: (text) => {
            out.push(text);
          },
          stderr: (text) => {
            out.push(text);
          },
        },
      },
    );
    expect(result.code).toBe(1);
    // SAFETY: rls check --json prints the result envelope with its RlsCheckReport as data.
    const { data: report } = JSON.parse(out.join("")) as {
      readonly data: {
        readonly dryRun: {
          readonly policies: number;
          readonly failures: readonly {
            readonly name: string;
            readonly code?: string;
          }[];
        };
      };
    };
    expect(report.dryRun.policies).toBe(3);
    expect(
      report.dryRun.failures.map((item) => [item.name, item.code]),
    ).toStrictEqual([
      ["doc_write", "3F000"],
      ["note_read", "42P01"],
    ]);
    const left = await db.admin.query<{ policyname: string; qual: string }>(
      "select policyname, qual from pg_policies where tablename = 'doc'",
    );
    expect(left.rows).toStrictEqual([
      { policyname: "doc_read", qual: "false" },
    ]);
  });
});
