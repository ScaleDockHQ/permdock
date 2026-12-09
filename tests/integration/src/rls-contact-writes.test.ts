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
  "../fixtures/contact-writes",
);

const SETUP = `
create role authenticated nologin;
create role anon nologin;
grant authenticated to tester;
create table customer_members (customer_id text not null, user_id text not null, role text not null, via text);
create table portal_users (user_id text primary key);
create table bookings (id text primary key, customer_id text not null, user_id text not null, status text not null default 'open');
insert into bookings values ('b1', 'c1', 'contact1', 'open'), ('b2', 'c1', 'user1', 'open'), ('b3', 'c1', 'contact2', 'open');
insert into portal_users values ('contact1'), ('contact2');
insert into customer_members values ('c1', 'contact2', 'signer', 'contact');
grant select, update, delete on bookings to authenticated;
grant select on customer_members, portal_users to authenticated;
`;

type Mode = "database" | "jwt";

const MEMBERSHIPS: Readonly<Record<string, string>> = {
  contact2: JSON.stringify([
    { scope: "customer", id: "c1", roles: ["signer"], via: "contact" },
  ]),
};

describe.each(["database", "jwt"] as const)(
  "rls.contacts.table in %s mode",
  (mode: Mode) => {
    let db: Postgres | undefined;

    beforeAll(async () => {
      const dir = mkdtempSync(join(tmpdir(), "permdock-contact-writes-"));
      const out = join(dir, "rls.sql");
      const result = await rlsGenerate(
        ["--target", "sql", "--authorize", mode, "--out", out],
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

    /** The settings of a session; `claim` is the token's principal_kind. */
    const session = (user: string, claim: boolean) => ({
      role: "authenticated",
      settings: {
        "app.user_id": user,
        "app.memberships": MEMBERSHIPS[user] ?? "[]",
        ...(claim ? { "app.principal_kind": "contact" } : {}),
      },
    });

    const write = async (
      user: string,
      sql: string,
      claim = user.startsWith("contact"),
    ): Promise<number> =>
      defined(db).as(session(user, claim), async () => {
        const result = await defined(db).tester.query(sql);
        return result.rowCount ?? 0;
      });

    it("lets a contact read its own booking", async () => {
      const rows = await defined(db).as(session("contact1", true), async () =>
        (
          await defined(db).tester.query<{ readonly id: string }>(
            "select id from bookings order by id",
          )
        ).rows.map((row) => row.id),
      );
      expect(rows).toStrictEqual(["b1"]);
    });

    it("keeps a contact's write out of a grant no contact may use", async () => {
      expect(
        await write(
          "contact1",
          "update bookings set status = 'x' where id = 'b1'",
        ),
      ).toBe(0);
      expect(
        await write("contact1", "delete from bookings where id = 'b1'"),
      ).toBe(0);
    });

    it("lets a user write through the same grant", async () => {
      expect(
        await write(
          "user1",
          "update bookings set status = 'x' where id = 'b2'",
        ),
      ).toBe(1);
      expect(await write("user1", "delete from bookings where id = 'b2'")).toBe(
        1,
      );
    });

    it("lets a contact write through a role whose for lists contact", async () => {
      expect(
        await write(
          "contact2",
          "update bookings set status = 'x' where id = 'b3'",
        ),
      ).toBe(1);
    });

    if (mode === "database") {
      it("reads the contacts table, not the claim", async () => {
        expect(
          await write(
            "contact1",
            "update bookings set status = 'x' where id = 'b1'",
            false,
          ),
        ).toBe(0);
        expect(
          await write(
            "user1",
            "update bookings set status = 'x' where id = 'b2'",
            true,
          ),
        ).toBe(1);
      });
    } else {
      it("reads the claim: a token minted before the hook wrote it still writes", async () => {
        expect(
          await write(
            "contact1",
            "update bookings set status = 'x' where id = 'b1'",
            false,
          ),
        ).toBe(1);
      });
    }
  },
);
