import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));

const user = (n: number): string =>
  `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const row = (n: number): string =>
  `10000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const req = (n: number): string =>
  `20000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

const O1 = "90000000-0000-4000-8000-000000000001";
const O2 = "90000000-0000-4000-8000-000000000002";
const ANNA = user(1);
const BEN = user(2);
const CLEO = user(3);
const DAN = user(4);
const GONE = user(5);
const EVE = user(6);
const FINN = user(7);
const COVER = user(8);
const NARROW = user(9);
const USERS = [ANNA, BEN, CLEO, DAN, GONE, EVE, FINN, COVER, NARROW];

// In O1 Anna manages Ben, Ben manages Cleo, Dan reports to Gone, whose
// employment has ended, and Eve and Finn manage each other. In O2 Cleo manages
// Anna. The edge view drops managers whose employment has ended, as
// CentraKit's approval_reporting_lines does.
const SETUP = `
create role authenticated nologin;
create role anon nologin;
grant authenticated, anon to tester;
create schema auth;
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
create table public.job (id text primary key, "orgId" uuid not null, "ownerId" uuid not null);
create table public.employees (
  id uuid primary key,
  organization_id uuid not null,
  user_id uuid,
  manager_id uuid references public.employees (id),
  ended_at timestamptz
);
create view public.approval_reporting_lines as
  select e.user_id, m.user_id as manager_id, e.organization_id
  from public.employees e
  join public.employees m on m.id = e.manager_id and m.organization_id = e.organization_id
  where e.user_id is not null and m.user_id is not null and m.ended_at is null;
create table public.time_off_requests (id uuid primary key, organization_id uuid not null, employee_id uuid not null references public.employees (id));
create table public.expenses (id uuid primary key, organization_id uuid not null, employee_id uuid not null references public.employees (id), kind text not null);
create table public.timesheets (id uuid primary key, organization_id uuid not null, employee_id uuid not null references public.employees (id));
insert into public.employees (id, organization_id, user_id, manager_id, ended_at) values
  ('${row(1)}', '${O1}', '${ANNA}', null, null),
  ('${row(2)}', '${O1}', '${BEN}', '${row(1)}', null),
  ('${row(3)}', '${O1}', '${CLEO}', '${row(2)}', null),
  ('${row(5)}', '${O1}', '${GONE}', null, now() - interval '1 day'),
  ('${row(4)}', '${O1}', '${DAN}', '${row(5)}', null),
  ('${row(6)}', '${O1}', '${EVE}', null, null),
  ('${row(7)}', '${O1}', '${FINN}', '${row(6)}', null),
  ('${row(23)}', '${O2}', '${CLEO}', null, null),
  ('${row(21)}', '${O2}', '${ANNA}', '${row(23)}', null);
update public.employees set manager_id = '${row(7)}' where id = '${row(6)}';
insert into public.time_off_requests values
  ('${req(1)}', '${O1}', '${row(1)}'),
  ('${req(2)}', '${O1}', '${row(2)}'),
  ('${req(3)}', '${O1}', '${row(3)}'),
  ('${req(4)}', '${O1}', '${row(4)}'),
  ('${req(6)}', '${O1}', '${row(6)}'),
  ('${req(7)}', '${O1}', '${row(7)}'),
  ('${req(21)}', '${O2}', '${row(21)}');
insert into public.expenses values
  ('${req(31)}', '${O1}', '${row(3)}', 'claim'),
  ('${req(32)}', '${O1}', '${row(3)}', 'mileage'),
  ('${req(33)}', '${O1}', '${row(2)}', 'claim');
insert into public.timesheets values
  ('${req(41)}', '${O1}', '${row(3)}'),
  ('${req(42)}', '${O1}', '${row(2)}');
`;

const TABLES = {
  time_off: "public.time_off_requests",
  expense_claim: "public.expenses",
  timesheet: "public.timesheets",
} as const;

const NAMES = ["time_off", "expense_claim", "timesheet"] as const;

let db: Postgres | undefined;

function started(): Postgres {
  if (db === undefined) {
    throw new Error("PermDock: Postgres was not started");
  }
  return db;
}

async function as<T extends Record<string, unknown>>(
  who: string,
  sql: string,
  values: unknown[] = [],
  tenants: readonly string[] = [O1, O2],
): Promise<readonly T[]> {
  const target = started();
  const memberships = tenants.map((id) => ({
    scope: "tenant",
    id,
    roles: ["admin"],
  }));
  return target.as(
    {
      role: "authenticated",
      settings: {
        "request.jwt.claims": JSON.stringify({ sub: who, memberships }),
      },
    },
    async () => (await target.tester.query<T>(sql, values)).rows,
  );
}

async function decides(
  who: string,
  name: keyof typeof TABLES,
  id: string,
): Promise<boolean> {
  const rows = await as<{ ok: boolean }>(
    who,
    `select permdock.permdock_${name}_decides($1) as ok`,
    [id],
  );
  return rows[0]?.ok === true;
}

async function decidesMany(
  who: string,
  name: keyof typeof TABLES,
  ids: readonly string[],
): Promise<string[]> {
  const rows = await as<{ ids: string[] }>(
    who,
    `select permdock.permdock_${name}_decides_many($1::uuid[]) as ids`,
    [ids],
  );
  return [...(rows[0]?.ids ?? [])].toSorted();
}

async function rowIds(who: string, sql: string): Promise<string[]> {
  return (await as<{ id: string }>(who, sql)).map((one) => one.id).toSorted();
}

describe("approval deciders over an edge view", () => {
  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-approval-deciders-"));
    try {
      const out = join(dir, "rls.sql");
      const result = await rlsGenerate(["--target", "sql", "--out", out], {
        cwd: join(HERE, "../fixtures/approval-deciders"),
      });
      if (result.code !== 0) {
        throw new Error(`rls generate: ${result.stdout}`);
      }
      db = await startPostgres([SETUP, readFileSync(out, "utf8")]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    await started().admin.query(
      `insert into permdock.approval_delegations (id, delegator, delegate, tenant, resources, "from", "until") values
      ('ben-away', $1, $2, $4, null, now() - interval '1 day', now() + interval '1 day'),
      ('ben-leave-only', $1, $3, $4, array['leave'], now() - interval '1 day', now() + interval '1 day')`,
      [BEN, COVER, NARROW, O1],
    );
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("lets a manager up the chain decide, never the requester", async () => {
    expect(await decides(ANNA, "time_off", req(3))).toBe(true);
    expect(await decides(BEN, "time_off", req(3))).toBe(true);
    expect(await decides(ANNA, "time_off", req(2))).toBe(true);
    expect(await decides(ANNA, "time_off", req(1))).toBe(false);
    expect(await decides(CLEO, "time_off", req(3))).toBe(false);
    expect(await decides(BEN, "time_off", req(1))).toBe(false);
  });

  it("walks only the request's tenant and skips ended managers", async () => {
    expect(await decides(CLEO, "time_off", req(21))).toBe(true);
    expect(await decides(CLEO, "time_off", req(1))).toBe(false);
    expect(await decides(GONE, "time_off", req(4))).toBe(false);
    expect(await decides(ANNA, "time_off", req(21))).toBe(false);
  });

  it("decides only in a tenant the caller still belongs to", async () => {
    const single = await as<{ ok: boolean }>(
      CLEO,
      "select permdock.permdock_time_off_decides($1) as ok",
      [req(21)],
      [O1],
    );
    expect(single[0]?.ok).toBe(false);
    const many = await as<{ ids: string[] }>(
      ANNA,
      "select permdock.permdock_time_off_decides_many($1::uuid[]) as ids",
      [[req(2), req(3)]],
      [O2],
    );
    expect(many[0]?.ids).toStrictEqual([]);
  });

  it("ends a cycle in the reporting lines", async () => {
    expect(await decides(EVE, "time_off", req(7))).toBe(true);
    expect(await decides(FINN, "time_off", req(6))).toBe(true);
    expect(await decides(EVE, "time_off", req(6))).toBe(false);
    expect(await decidesMany(EVE, "time_off", [req(6), req(7)])).toStrictEqual([
      req(7),
    ]);
  });

  it("follows a cover only for its resource", async () => {
    expect(await decides(COVER, "time_off", req(3))).toBe(true);
    expect(await decides(COVER, "timesheet", req(41))).toBe(true);
    expect(await decides(NARROW, "time_off", req(3))).toBe(true);
    expect(await decides(NARROW, "timesheet", req(41))).toBe(false);
    expect(await decides(NARROW, "expense_claim", req(31))).toBe(false);
    expect(await decides(COVER, "time_off", req(2))).toBe(false);
  });

  it("decides only the rows match admits", async () => {
    expect(await decides(BEN, "expense_claim", req(31))).toBe(true);
    expect(await decides(BEN, "expense_claim", req(32))).toBe(false);
    expect(
      await decidesMany(BEN, "expense_claim", [req(31), req(32), req(33)]),
    ).toStrictEqual([req(31)]);
  });

  it("answers in the set form what the single form answers for each id", async () => {
    const all: Record<keyof typeof TABLES, string[]> = {
      time_off: [],
      expense_claim: [],
      timesheet: [],
    };
    for (const name of NAMES) {
      all[name] = (
        await started().admin.query<{ id: string }>(
          `select id from ${TABLES[name]}`,
        )
      ).rows.map((one) => one.id);
    }
    for (const who of USERS) {
      for (const name of NAMES) {
        const single: string[] = [];
        for (const id of all[name]) {
          if (await decides(who, name, id)) {
            single.push(id);
          }
        }
        expect(
          await decidesMany(who, name, all[name]),
          `${who} ${name}`,
        ).toStrictEqual(single.toSorted());
      }
    }
  });

  it("answers the row helpers over the edges, per tenant", async () => {
    const manages = async (who: string, id: string): Promise<boolean> =>
      (
        await as<{ ok: boolean }>(
          who,
          "select permdock.permdock_manages_row($1) as ok",
          [id],
        )
      )[0]?.ok === true;
    expect(await manages(ANNA, row(3))).toBe(true);
    expect(await manages(CLEO, row(3))).toBe(false);
    expect(await manages(CLEO, row(21))).toBe(true);
    expect(await manages(CLEO, row(1))).toBe(false);
    expect(
      await rowIds(
        ANNA,
        `select permdock.permdock_managed_row_ids_in('${O1}') as id`,
      ),
    ).toStrictEqual([row(2), row(3)]);
    expect(
      await rowIds(CLEO, "select permdock.permdock_managed_row_ids() as id"),
    ).toStrictEqual([row(21)]);
    expect(
      await rowIds(EVE, "select permdock.permdock_managed_row_ids() as id"),
    ).toStrictEqual([row(7)]);
  });

  it("is closed to anon", async () => {
    const target = started();
    await expect(
      target.as({ role: "anon", settings: {} }, async () =>
        target.tester.query(
          "select permdock.permdock_time_off_decides_many(array[]::uuid[])",
        ),
      ),
    ).rejects.toThrow(/permission denied/u);
  });
});
