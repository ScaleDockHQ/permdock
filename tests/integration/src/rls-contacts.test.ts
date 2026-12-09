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
  "../fixtures/contacts",
);

const SETUP = `
create role authenticated nologin;
create role anon nologin;
grant authenticated to tester;
create table customer_members (customer_id text not null, user_id text not null, role text not null, via text);
create table quote (id text primary key, customer_id text not null, status text not null default 'open');
insert into quote values ('q1', 'c1', 'open'), ('q2', 'c2', 'open');
insert into customer_members values
  ('c1', 'staff1', 'buyer', 'staff'),
  ('c1', 'contact1', 'buyer', 'contact'),
  ('c1', 'contact2', 'buyer', 'contact'),
  ('c1', 'contact2', 'signer', 'contact'),
  ('c1', 'staff2', 'signer', 'staff');
grant select, update on quote to authenticated;
grant select on customer_members to authenticated;
`;

describe("rls.contacts in generated RLS", () => {
  let db: Postgres | undefined;

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-contacts-"));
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

  const asUser = (user: string) => ({
    role: "authenticated",
    settings: { "app.user_id": user },
  });

  const read = async (user: string): Promise<string[]> =>
    defined(db).as(asUser(user), async () =>
      (
        await defined(db).tester.query<{ readonly id: string }>(
          "select id from quote order by id",
        )
      ).rows.map((row) => row.id),
    );

  const update = async (user: string): Promise<number> =>
    defined(db).as(asUser(user), async () => {
      const result = await defined(db).tester.query(
        "update quote set status = 'changed' where id = 'q1'",
      );
      return result.rowCount ?? 0;
    });

  it("lets a contact read what its role grants to read", async () => {
    expect(await read("contact1")).toStrictEqual(["q1"]);
    expect(await read("staff1")).toStrictEqual(["q1"]);
  });

  it("keeps a contact's write out of a role without for", async () => {
    expect(await update("contact1")).toBe(0);
  });

  it("lets staff write through the same role", async () => {
    expect(await update("staff1")).toBe(1);
  });

  it("lets a contact accept through a role whose for lists contact", async () => {
    expect(await update("contact2")).toBe(1);
  });

  it("keeps a staff member's signer role off for a staff-only kind", async () => {
    expect(await update("staff2")).toBe(0);
  });
});
