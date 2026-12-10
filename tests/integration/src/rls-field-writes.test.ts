import type { RlsParityFixture } from "permdock/testing";

import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { testRlsParity } from "permdock/testing";
import { Client, DatabaseError } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { permissions } from "../fixtures/rls-field-writes/permissions.ts";
import { policy } from "../fixtures/rls-field-writes/policy.ts";
import { runPipingDbUrl } from "./db-url.ts";
import { startPostgres, databaseUri, testerUri } from "./support/postgres.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/rls-field-writes");

type Dialect = "supabase" | "neon" | "guc";
type Shape = { readonly dialect: Dialect; readonly revoke: boolean };

const SHAPES: readonly Shape[] = (["supabase", "neon", "guc"] as const).flatMap(
  (dialect) => [
    { dialect, revoke: false },
    { dialect, revoke: true },
  ],
);

const ROLES = `
create role authenticated nologin;
create role anon nologin;
create role anonymous nologin;
grant authenticated, anon, anonymous to tester;
`;

const CLAIMS = `coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb`;

const STUBS: Readonly<Record<Dialect, string>> = {
  supabase: `
create schema auth;
create function auth.jwt() returns jsonb language sql stable as $$ select ${CLAIMS} $$;
create function auth.uid() returns uuid language sql stable as $$ select nullif(auth.jwt() ->> 'sub', '')::uuid $$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
`,
  neon: `
create schema auth;
create function auth.session() returns jsonb language sql stable as $$ select ${CLAIMS} $$;
create function auth.user_id() returns text language sql stable as $$ select nullif(auth.session() ->> 'sub', '') $$;
grant usage on schema auth to authenticated, anonymous;
grant execute on all functions in schema auth to authenticated, anonymous;
`,
  guc: "",
};

const TABLES = `
grant usage on schema public to authenticated, anon, anonymous;
create table public.employees (
  id text primary key,
  "orgId" text not null,
  name text not null,
  salary integer not null
);
insert into public.employees values ('e-1', 'acme', 'Ada', 100), ('e-2', 'globex', 'Bo', 200);
create table public.invoice (
  id text primary key,
  "orgId" text not null,
  docstatus integer not null default 0,
  title text not null,
  amount integer not null default 0,
  lines text not null default '',
  "paymentReference" text
);
insert into public.invoice values
  ('draft', 'acme', 0, 'Draft', 10, 'a', null),
  ('sent', 'acme', 1, 'Sent', 20, 'b', null),
  ('theirs', 'globex', 1, 'Theirs', 30, 'c', null);
create table public.notes (
  seq bigint generated always as identity primary key,
  id uuid not null default gen_random_uuid(),
  "orgId" text not null,
  body text not null,
  ticket serial not null,
  "stampedAt" timestamptz not null default clock_timestamp()
);
grant usage on sequence public.notes_ticket_seq to authenticated;
-- Defaults that must never run twice: a sequence the column does not own, and
-- an allocator that draws a number and records it.
create sequence public.voucher_numbers;
select setval('public.voucher_numbers', 100);
create sequence public.allocation_numbers;
select setval('public.allocation_numbers', 500);
grant usage on sequence public.voucher_numbers to authenticated;
create table public.allocations (n bigint not null);
create function public.allocate_code() returns text
language plpgsql volatile security definer set search_path = ''
as $$
declare
  v bigint := nextval('public.allocation_numbers');
begin
  insert into public.allocations values (v);
  return 'A-' || v;
end;
$$;
grant execute on function public.allocate_code() to authenticated;
create table public.vouchers (
  id text primary key,
  "orgId" text not null,
  body text not null,
  number bigint not null default nextval('public.voucher_numbers'),
  code text not null default public.allocate_code()
);
-- A table the field-writes trigger does not guard, with a serial the client draws.
create table public.counters (n serial primary key);
grant insert on public.counters to authenticated, anon;
grant usage on sequence public.counters_n_seq to authenticated, anon;
-- A block RPC that recomputes totals with owner rights, past RLS and the trigger.
create function public.recompute_invoice(p_id text) returns void
language sql security definer set search_path = ''
as $$ update public.invoice set amount = amount + 1, lines = lines || '+' where id = p_id $$;
revoke all on function public.recompute_invoice(text) from public;
grant execute on function public.recompute_invoice(text) to authenticated;
`;

const IDS = {
  owner: "00000000-0000-4000-8000-0000000000a1",
  accountant: "00000000-0000-4000-8000-0000000000b2",
  cashier: "00000000-0000-4000-8000-0000000000c3",
  clerk: "00000000-0000-4000-8000-0000000000d4",
  planner: "00000000-0000-4000-8000-0000000000e5",
  hr: "00000000-0000-4000-8000-0000000000f6",
} as const;

type Who = keyof typeof IDS;

const WHO: readonly Who[] = [
  "owner",
  "accountant",
  "cashier",
  "clerk",
  "planner",
  "hr",
];

function settingsFor(dialect: Dialect, who: Who): Record<string, string> {
  const memberships = JSON.stringify([
    { scope: "tenant", id: "acme", roles: [who] },
  ]);
  return dialect === "guc"
    ? { "app.user_id": IDS[who], "app.memberships": memberships }
    : {
        "request.jwt.claims": JSON.stringify({
          sub: IDS[who],
          role: "authenticated",
          // SAFETY: parses the memberships JSON built above; the value is only re-serialized
          memberships: JSON.parse(memberships) as unknown,
        }),
      };
}

function shapeName(shape: Shape): string {
  return `fieldwrites_${shape.dialect}${shape.revoke ? "_revoke" : ""}`;
}

function configFor(shape: Shape): string {
  return `export default ${JSON.stringify(
    {
      permissions: join(FIXTURE, "permissions.ts"),
      policy: join(FIXTURE, "policy.ts"),
      rls: {
        dialect: shape.dialect,
        scopeTypes: { tenant: "text" },
        tables: {
          employee: "employees",
          invoice: "invoice",
          note: "notes",
          voucher: "vouchers",
        },
        fields: "views",
        revokeColumns: shape.revoke,
        fieldWrites: true,
      },
    },
    null,
    2,
  )};\n`;
}

type Outcome = {
  readonly code?: string;
  readonly hint?: string;
  readonly column?: string;
  readonly rows: readonly Record<string, unknown>[];
  readonly rowCount: number;
};

/** One statement as `who`, in a transaction that rolls back. */
async function as(
  client: Client,
  shape: Shape,
  who: Who,
  sql: string,
  values: readonly unknown[] = [],
): Promise<Outcome> {
  await client.query("begin");
  try {
    await client.query(
      `set local role ${shape.dialect === "neon" ? "authenticated" : "authenticated"}`,
    );
    for (const [name, value] of Object.entries(
      settingsFor(shape.dialect, who),
    )) {
      await client.query("select set_config($1, $2, true)", [name, value]);
    }
    const result = await client.query(sql, [...values]);
    return { rows: result.rows, rowCount: result.rowCount ?? 0 };
  } catch (error) {
    const fields = error instanceof DatabaseError ? error : undefined;
    return {
      rows: [],
      rowCount: 0,
      ...(fields?.code === undefined ? {} : { code: fields.code }),
      ...(fields?.hint === undefined ? {} : { hint: fields.hint }),
      ...(fields?.column === undefined ? {} : { column: fields.column }),
    };
  } finally {
    await client.query("rollback");
  }
}

function parityFixtures(): readonly RlsParityFixture[] {
  const rows = {
    draft: {
      id: "draft",
      orgId: "acme",
      docstatus: 0,
      title: "Draft",
      amount: 10,
      lines: "a",
      paymentReference: "ref",
    },
    sent: {
      id: "sent",
      orgId: "acme",
      docstatus: 1,
      title: "Sent",
      amount: 20,
      lines: "b",
      paymentReference: "ref",
    },
    theirs: {
      id: "theirs",
      orgId: "globex",
      docstatus: 1,
      title: "Theirs",
      amount: 30,
      lines: "c",
      paymentReference: "ref",
    },
  } as const;
  const employee = {
    id: "e-1",
    orgId: "acme",
    name: "Ada",
    salary: 100,
  } as const;
  return WHO.flatMap((who) => {
    const subject = {
      id: IDS[who],
      tenant: "acme",
      memberships: [{ scope: "tenant", id: "acme", roles: [who] }],
    };
    return [
      ...Object.entries(rows).map(([name, row]) => ({
        name: `${who} updates ${name}`,
        subject,
        permission: permissions.invoice.update,
        row,
        table: "invoice",
      })),
      {
        name: `${who} updates employee`,
        subject,
        permission: permissions.employee.update,
        row: employee,
        table: "employees",
      },
    ];
  });
}

describe("rls generate fieldWrites (supabase, neon, guc)", () => {
  let db: Postgres | undefined;
  const dir = mkdtempSync(join(tmpdir(), "permdock-fieldwrites-"));
  const clients = new Map<string, Client>();
  const fixturesPath = join(dir, "rls.fixtures.json");

  beforeAll(async () => {
    const fixture = (
      who: Who,
      row: unknown,
      newRow: unknown,
      expected: string,
    ) => ({
      subject: {
        id: IDS[who],
        tenant: "acme",
        memberships: [{ scope: "tenant", id: "acme", roles: [who] }],
      },
      row,
      newRow,
      action: "invoice.update",
      expected,
    });
    const sent = {
      id: "sent",
      orgId: "acme",
      docstatus: 1,
      title: "Sent",
      amount: 20,
      lines: "b",
      paymentReference: null,
    };
    writeFileSync(
      fixturesPath,
      `${JSON.stringify(
        [
          fixture("owner", sent, { ...sent, amount: 21 }, "denied"),
          fixture(
            "cashier",
            sent,
            { ...sent, paymentReference: "p-1" },
            "granted",
          ),
          fixture("cashier", sent, { ...sent, title: "Sent!" }, "denied"),
          fixture(
            "accountant",
            { ...sent, id: "draft", docstatus: 0 },
            { ...sent, id: "draft", docstatus: 0, amount: 21 },
            "granted",
          ),
        ],
        null,
        2,
      )}\n`,
    );
    db = await startPostgres([ROLES]);
    for (const shape of SHAPES) {
      const name = shapeName(shape);
      const cwd = join(dir, name);
      const out = join(cwd, "rls.sql");
      mkdirSync(cwd);
      writeFileSync(join(cwd, "permdock.config.ts"), configFor(shape));
      const generated = await runPipingDbUrl(
        [
          "rls",
          "generate",
          "--target",
          "sql",
          "--dialect",
          shape.dialect,
          "--out",
          out,
        ],
        { cwd },
      );
      if (generated.code !== 0) {
        throw new Error(`rls generate ${name}: ${generated.stdout}`);
      }
      await db.admin.query(`create database ${name}`);
      const admin = new Client({ connectionString: databaseUri(db.uri, name) });
      await admin.connect();
      try {
        await admin.query(
          [STUBS[shape.dialect], TABLES, readFileSync(out, "utf8")].join("\n"),
        );
      } catch (cause) {
        throw new Error(`apply ${name}`, { cause });
      } finally {
        await admin.end();
      }
      const tester = new Client({ connectionString: testerUri(db.uri, name) });
      await tester.connect();
      clients.set(name, tester);
    }
  }, 240_000);

  afterAll(async () => {
    for (const client of clients.values()) {
      await client.end();
    }
    rmSync(dir, { recursive: true, force: true });
    await db?.stop();
  });

  function clientOf(shape: Shape): Client {
    const found = clients.get(shapeName(shape));
    if (found === undefined) {
      throw new Error("PermDock: database missing");
    }
    return found;
  }

  describe.each(SHAPES)("$dialect revoke=$revoke", (shape) => {
    it("hides salary from a planner's read and refuses their write of it", async () => {
      const read = await as(
        clientOf(shape),
        shape,
        "planner",
        "select * from employees_visible where id = 'e-1'",
      );
      expect(read.rows).toStrictEqual([
        { id: "e-1", orgId: "acme", name: "Ada", salary: null },
      ]);
      const write = await as(
        clientOf(shape),
        shape,
        "planner",
        "update employees set salary = 1 where id = 'e-1'",
      );
      expect(write).toMatchObject({
        code: "42501",
        hint: "field-not-writable",
        column: "salary",
      });
      const name = await as(
        clientOf(shape),
        shape,
        "planner",
        "update employees set name = 'Ada L' where id = 'e-1'",
      );
      expect(name.rowCount).toBe(1);
    });

    it("lets an HR member write salary", async () => {
      const write = await as(
        clientOf(shape),
        shape,
        "hr",
        "update employees set salary = 1 where id = 'e-1'",
      );
      expect(write.code).toBeUndefined();
      expect(write.rowCount).toBe(1);
    });

    it("makes a submitted invoice read-only for every role, the owner included", async () => {
      for (const who of ["owner", "accountant"] as const) {
        const write = await as(
          clientOf(shape),
          shape,
          who,
          "update invoice set amount = 99 where id = 'sent'",
        );
        expect({ who, ...write }).toMatchObject({
          who,
          code: "42501",
          hint: "field-not-writable",
          column: "amount",
        });
        const lines = await as(
          clientOf(shape),
          shape,
          who,
          "update invoice set lines = 'x', title = 'T' where id = 'sent'",
        );
        expect({ who, code: lines.code, column: lines.column }).toStrictEqual({
          who,
          code: "42501",
          column: "lines",
        });
      }
    });

    it("still lets the other columns of a submitted invoice change, and drafts take every column", async () => {
      const title = await as(
        clientOf(shape),
        shape,
        "accountant",
        "update invoice set title = 'Renamed' where id = 'sent'",
      );
      expect(title.rowCount).toBe(1);
      const draft = await as(
        clientOf(shape),
        shape,
        "accountant",
        "update invoice set amount = 99, lines = 'z' where id = 'draft'",
      );
      expect(draft.rowCount).toBe(1);
    });

    it("lets a role whose allow lists paymentReference write it on a submitted invoice", async () => {
      const ref = await as(
        clientOf(shape),
        shape,
        "cashier",
        `update invoice set "paymentReference" = 'p-1' where id = 'sent'`,
      );
      expect(ref.code).toBeUndefined();
      expect(ref.rowCount).toBe(1);
      const title = await as(
        clientOf(shape),
        shape,
        "cashier",
        "update invoice set title = 'x' where id = 'sent'",
      );
      expect(title).toMatchObject({ code: "42501", column: "title" });
      const amount = await as(
        clientOf(shape),
        shape,
        "cashier",
        "update invoice set amount = 1 where id = 'sent'",
      );
      expect(amount).toMatchObject({ code: "42501", column: "amount" });
    });

    it("keeps a security definer function able to recompute a submitted invoice", async () => {
      const result = await as(
        clientOf(shape),
        shape,
        "cashier",
        "select public.recompute_invoice('sent')",
      );
      expect(result.code).toBeUndefined();
    });

    it("lets a clerk insert a draft with the columns the create grant lists and refuses the rest", async () => {
      const ok = await as(
        clientOf(shape),
        shape,
        "clerk",
        `insert into invoice (id, "orgId", title, amount, lines) values ('n-1', 'acme', 'New', 5, 'l')`,
      );
      expect(ok.code).toBeUndefined();
      expect(ok.rowCount).toBe(1);
      const status = await as(
        clientOf(shape),
        shape,
        "clerk",
        `insert into invoice (id, "orgId", docstatus, title) values ('n-2', 'acme', 1, 'New')`,
      );
      expect(status).toMatchObject({ code: "42501", column: "docstatus" });
      const reference = await as(
        clientOf(shape),
        shape,
        "clerk",
        `insert into invoice (id, "orgId", title, "paymentReference") values ('n-3', 'acme', 'New', 'r')`,
      );
      expect(reference).toMatchObject({
        code: "42501",
        column: "paymentReference",
      });
    });

    it("lets an insert keep the values an identity, a serial and volatile defaults fill in", async () => {
      const ok = await as(
        clientOf(shape),
        shape,
        "clerk",
        `insert into notes ("orgId", body) values ('acme', 'a'), ('acme', 'b') returning seq, ticket`,
      );
      expect(ok.code).toBeUndefined();
      expect(ok.rowCount).toBe(2);
    });

    it("refuses a client value in a sequence column and replaces one a volatile default hides", async () => {
      const ticket = await as(
        clientOf(shape),
        shape,
        "clerk",
        `insert into notes ("orgId", body, ticket) values ('acme', 'a', 999)`,
      );
      expect(ticket).toMatchObject({
        code: "42501",
        hint: "field-not-writable",
        column: "ticket",
      });
      const seq = await as(
        clientOf(shape),
        shape,
        "clerk",
        `insert into notes (seq, "orgId", body) overriding system value values (999, 'acme', 'a')`,
      );
      expect(seq).toMatchObject({ code: "42501", column: "seq" });
      const chosen = "00000000-0000-4000-8000-00000000abcd";
      const id = await as(
        clientOf(shape),
        shape,
        "clerk",
        `insert into notes (id, "orgId", body, "stampedAt") values ($1, 'acme', 'a', '2000-01-01T00:00:00Z') returning id, "stampedAt"`,
        [chosen],
      );
      expect(id.code).toBeUndefined();
      expect(id.rows[0]?.["id"]).not.toBe(chosen);
      expect(
        new Date(String(id.rows[0]?.["stampedAt"])).getUTCFullYear(),
      ).not.toBe(2000);
    });

    it("never runs again a default that draws from a sequence or writes a row", async () => {
      const positions = async (): Promise<readonly [number, number]> => {
        const admin = new Client({
          connectionString: databaseUri(db?.uri ?? "", shapeName(shape)),
        });
        await admin.connect();
        try {
          const { rows } = await admin.query<{ v: string; a: string }>(
            "select (select last_value from public.voucher_numbers) as v, (select last_value from public.allocation_numbers) as a",
          );
          return [Number(rows[0]?.v), Number(rows[0]?.a)];
        } finally {
          await admin.end();
        }
      };
      const insert = `insert into vouchers (id, "orgId", body) values ('v-1', 'acme', 'a')`;
      // The owner may write every column: the defaults run once, as Postgres runs them.
      const [v0, a0] = await positions();
      const owner = await as(clientOf(shape), shape, "owner", insert);
      expect(owner.code).toBeUndefined();
      expect(owner.rowCount).toBe(1);
      expect(await positions()).toStrictEqual([v0 + 1, a0 + 1]);
      // A clerk may not write number or code. Their defaults cannot be told from
      // a client value without running them again, so the value counts as
      // written and the insert is refused, still with one draw each.
      const clerk = await as(clientOf(shape), shape, "clerk", insert);
      expect(clerk).toMatchObject({
        code: "42501",
        hint: "field-not-writable",
      });
      expect(["number", "code"]).toContain(clerk.column);
      expect(await positions()).toStrictEqual([v0 + 2, a0 + 2]);
      // A value the owner sends skips the sequence default and draws nothing more.
      const sent = await as(
        clientOf(shape),
        shape,
        "owner",
        `insert into vouchers (id, "orgId", body, number) values ('v-2', 'acme', 'a', 7)`,
      );
      expect(sent.code).toBeUndefined();
      expect(await positions()).toStrictEqual([v0 + 2, a0 + 3]);
    });

    it("re-runs only defaults made of immutable, stable or listed clock and random calls", async () => {
      const { rows } = await clientOf(shape).query<{
        col: string;
        ok: boolean;
      }>(
        `select t.col, permdock.permdock_column_default_rerunnable(t.tab::regclass, t.col) as ok
         from (values ('public.notes', 'id'), ('public.notes', 'stampedAt'), ('public.invoice', 'docstatus'),
           ('public.invoice', 'title'), ('public.vouchers', 'number'), ('public.vouchers', 'code')) t(tab, col)`,
      );
      expect(
        Object.fromEntries(rows.map((row) => [row.col, row.ok])),
      ).toStrictEqual({
        id: true,
        stampedAt: true,
        docstatus: true,
        title: false,
        number: false,
        code: false,
      });
    });

    it("answers null from the insert helpers outside the field-writes trigger", async () => {
      const client = clientOf(shape);
      const call = async (
        role: "authenticated" | "anon",
        table: string,
        column: string,
      ): Promise<unknown> => {
        await client.query("begin");
        try {
          await client.query(`set local role ${role}`);
          await client.query(`insert into public.counters default values`);
          const { rows } = await client.query<{
            sequence: unknown;
            fresh: unknown;
            written: unknown;
          }>(
            `select permdock.permdock_column_sequence_value($1::regclass, $2) as sequence,
               permdock.permdock_column_default($1::regclass, $2) as fresh,
               permdock.permdock_column_written($1::regclass, $2, '1'::jsonb) as written`,
            [table, column],
          );
          return rows[0];
        } finally {
          await client.query("rollback");
        }
      };
      const nothing = { sequence: null, fresh: null, written: null };
      // anon holds no usage on the helper schema here, as no anon policy needs it.
      await expect(call("anon", "public.counters", "n")).rejects.toMatchObject({
        code: "42501",
      });
      // With usage on the schema, anon still learns nothing.
      const admin = new Client({
        connectionString: databaseUri(db?.uri ?? "", shapeName(shape)),
      });
      await admin.connect();
      try {
        await admin.query("begin");
        // Neon's anonymous role is anonymous; the helpers grant to it there.
        const anonymous = shape.dialect === "neon" ? "anonymous" : "anon";
        await admin.query(`grant usage on schema permdock to ${anonymous}`);
        await admin.query(`grant insert on public.counters to ${anonymous}`);
        await admin.query(
          `grant usage on sequence public.counters_n_seq to ${anonymous}`,
        );
        await admin.query(`set local role ${anonymous}`);
        await admin.query("insert into public.counters default values");
        const { rows } = await admin.query(
          `select permdock.permdock_column_sequence_value('public.counters', 'n') as sequence,
             permdock.permdock_column_default('public.counters', 'n') as fresh,
             permdock.permdock_column_written('public.counters', 'n', '1'::jsonb) as written`,
        );
        expect(rows[0]).toStrictEqual(nothing);
      } finally {
        await admin.query("rollback");
        await admin.end();
      }
      // counters is not guarded, and the session just drew from its sequence.
      expect(await call("authenticated", "public.counters", "n")).toStrictEqual(
        nothing,
      );
      expect(
        await call("authenticated", "public.notes", "ticket"),
      ).toStrictEqual(nothing);
    });

    it("leaves writes by the table owner alone", async () => {
      const admin = new Client({
        connectionString: databaseUri(db?.uri ?? "", shapeName(shape)),
      });
      await admin.connect();
      try {
        await admin.query("begin");
        const result = await admin.query(
          "update invoice set amount = amount + 1 where id = 'sent'",
        );
        await admin.query("rollback");
        expect(result.rowCount).toBe(1);
      } finally {
        await admin.end();
      }
    });

    it("agrees with can(..., { field }) for every column of every fixture", async () => {
      const report = await testRlsParity(policy, {
        dialect: shape.dialect,
        fieldWrites: true,
        fixtures: parityFixtures(),
        query: async (sql, values) => {
          try {
            const result = await clientOf(shape).query(
              sql,
              values === undefined ? undefined : [...values],
            );
            return { rows: result.rows, rowCount: result.rowCount ?? 0 };
          } catch (error) {
            const code =
              error !== null && typeof error === "object" && "code" in error
                ? String(error.code)
                : undefined;
            return { rows: [], ...(code === undefined ? {} : { code }) };
          }
        },
      });
      expect(report.results.filter((item) => !item.ok)).toStrictEqual([]);
      const writes = report.results.flatMap((item) => item.writes ?? []);
      expect(writes.length).toBeGreaterThan(40);
      // A matrix that agrees with itself on all-false would prove nothing.
      expect(writes.some((item) => item.app && item.database === true)).toBe(
        true,
      );
      expect(writes.some((item) => !item.app && item.database === false)).toBe(
        true,
      );
    });

    it("rls verify tries an update per column against can(..., { field })", async () => {
      if (db === undefined) {
        throw new Error("PermDock: Postgres was not started");
      }
      const name = shapeName(shape);
      const result = await runPipingDbUrl(
        [
          "rls",
          "verify",
          "--db-url",
          testerUri(db.uri, name),
          "--fixtures",
          fixturesPath,
        ],
        { cwd: join(dir, name) },
      );
      expect(result.stdout).toContain("verified 4 fixture(s)");
      expect(result.code).toBe(0);
    });
  });
});
