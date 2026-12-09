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
  "../fixtures/exclusive-roles",
);

const SETUP = `
create role authenticated nologin;
create role anon nologin;
grant authenticated to tester;
create table branch_members (branch_id text not null, user_id text not null, role text not null);
create table till (id text primary key, branch_id text not null);
insert into branch_members values
  ('b1', 'u1', 'cashier'), ('b1', 'u2', 'till_auditor'), ('b2', 'u1', 'till_auditor');
`;

describe("exclusiveWith in the generated assignment triggers", () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-exclusive-"));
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

  /** The hint of the error the statements raise by commit, or `null`. */
  const attempt = async (statements: string): Promise<string | null> => {
    const admin = defined(db).admin;
    await admin.query("begin");
    try {
      await admin.query(statements);
      await admin.query("set constraints all immediate");
      return null;
    } catch (error) {
      // SAFETY: a Postgres error may carry a hint; String(error) covers any other value
      return (error as { readonly hint?: string }).hint ?? String(error);
    } finally {
      await admin.query("rollback");
    }
  };

  it("refuses a second row that pairs cashier and till_auditor for one person", async () => {
    expect(
      await attempt(
        "insert into branch_members values ('b1', 'u1', 'till_auditor')",
      ),
    ).toBe("conflicting-role");
    expect(
      await attempt(
        "insert into branch_members values ('b1', 'u2', 'cashier')",
      ),
    ).toBe("conflicting-role");
  });

  it("refuses a role change that leaves one person with both", async () => {
    expect(
      await attempt(
        "update branch_members set role = 'till_auditor' where branch_id = 'b1' and user_id = 'u1'; insert into branch_members values ('b1', 'u1', 'cashier')",
      ),
    ).toBe("conflicting-role");
  });

  it("allows the roles in another instance, and a swap in one transaction", async () => {
    expect(
      await attempt(
        "insert into branch_members values ('b2', 'u1', 'cashier')",
      ),
    ).toBe("conflicting-role");
    expect(
      await attempt(
        "insert into branch_members values ('b3', 'u1', 'cashier')",
      ),
    ).toBeNull();
    expect(
      await attempt(
        "delete from branch_members where branch_id = 'b1' and user_id = 'u1'; insert into branch_members values ('b1', 'u1', 'till_auditor')",
      ),
    ).toBeNull();
  });
});
