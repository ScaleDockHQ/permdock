import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { defined } from "./support/defined.ts";
import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate } from "./support/rls.ts";

const FIXTURE = join(
  dirname(fileURLToPath(import.meta.url)),
  "../fixtures/approval-excludes",
);

const SETUP = `
create role authenticated nologin;
create role anon nologin;
grant authenticated to tester;
create table org_members (org_id text not null, user_id text not null, role text not null);
create table bill (id text primary key, org_id text not null, entered_by text not null);
insert into org_members values ('o1', 'ann', 'controller'), ('o1', 'bob', 'clerk'), ('o1', 'cy', 'controller');
insert into bill values ('b1', 'o1', 'ann');
`;

describe("approval excludes in permdock_is_approver", () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-excludes-"));
    const out = join(dir, "rls.sql");
    const result = await rlsGenerate(
      ["--target", "sql", "--dialect", "guc", "--out", out],
      { cwd: FIXTURE },
    );
    if (result.code !== 0) {
      throw new Error(`rls generate: ${result.stdout}${result.stderr}`);
    }
    const sql = readFileSync(out, "utf8");
    rmSync(dir, { recursive: true, force: true });
    db = await startPostgres([SETUP, sql]);
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
  });

  /** `permdock_is_approver` for an `excluding` approver on bill `on`. */
  const approves = (user: string, on: string): Promise<boolean | undefined> =>
    defined(db).as(
      { role: "authenticated", settings: { "app.user_id": user } },
      async () =>
        (
          await defined(db).tester.query<{ readonly ok: boolean }>(
            `select permdock.permdock_is_approver(
               jsonb_build_object(
                 'kind', 'excluding',
                 'by', jsonb_build_object('kind', 'any-of', 'of', jsonb_build_array(
                   jsonb_build_object('kind', 'user', 'id', 'ann'),
                   jsonb_build_object('kind', 'user', 'id', 'cy'))),
                 'excludes', '[{"resource": "bill", "relation": "preparer"}]'::jsonb,
                 'on', $2::text),
               'o1') as ok`,
            [user, on],
          )
        ).rows[0]?.ok,
    );

  it("refuses the person who entered the bill, even as a listed approver", async () => {
    expect(await approves("ann", "b1")).toBe(false);
  });

  it("lets another listed approver through", async () => {
    expect(await approves("cy", "b1")).toBe(true);
  });

  it("refuses everyone without a row, a selector the policy lacks or a user", async () => {
    const wrong = await defined(db).as(
      { role: "authenticated", settings: { "app.user_id": "cy" } },
      async () =>
        (
          await defined(db).tester.query<{ readonly ok: boolean }>(
            `select permdock.permdock_is_approver(
               jsonb_build_object('kind', 'excluding', 'by', jsonb_build_object('kind', 'user', 'id', 'cy'),
                 'excludes', '[{"resource": "bill", "relation": "other"}]'::jsonb, 'on', 'b1'), 'o1') as ok`,
          )
        ).rows[0]?.ok,
    );
    expect(wrong).toBe(false);
    expect(await approves("cy", "")).toBe(false);
    expect(await approves("", "b1")).toBe(false);
  });
});
