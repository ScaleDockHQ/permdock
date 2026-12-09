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
const TOP = user(10);
const PAST = user(11);
const IVY = user(12);
const LAST = user(13);
const JO = user(14);
const TYPED = user(15);
const OTHER = user(16);
const STAND_IN = user(17);
const USERS = [
  ANNA,
  BEN,
  CLEO,
  DAN,
  GONE,
  EVE,
  FINN,
  COVER,
  NARROW,
  TOP,
  PAST,
  IVY,
  LAST,
  JO,
  TYPED,
  OTHER,
  STAND_IN,
];

/** The long chain: row 100 is TOP's, rows 101 to 112 have no account. */
const LONG = Array.from({ length: 13 }, (_, n) => 100 + n);

// In O1: Anna (row 1) heads the chain. Row 2 has no account and reports to
// Anna; Ben (row 3) reports to row 2. Row 4 has no account and reports to Ben;
// Cleo (row 5) reports to Ben. Gone (row 6) has left and reports to Anna; Dan
// (row 7) reports to Gone. Eve (row 8) and Finn (row 9) report to each other.
// Row 112 sits 12 steps below Top's row 100, through rows without accounts.
// In O2 row 21, without an account, reports to Cleo's row 23.
// Past (row 30) is still active by status but ended yesterday; Ivy (row 31)
// reports to Past. Last (row 32) ends today; Jo (row 33) reports to Last. Both
// managers report to Anna. Dates are UTC, the default time zone of `endsOn`.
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
create table public.staff (
  id uuid primary key,
  organization_id uuid not null,
  user_id uuid,
  reports_to uuid references public.staff (id),
  status text not null default 'active',
  ends_on date
);
create table public.absence_requests (id uuid primary key, organization_id uuid not null, staff_id uuid not null references public.staff (id));
create table public.hour_sheets (id uuid primary key, organization_id uuid not null, staff_id uuid not null references public.staff (id));
insert into public.staff (id, organization_id, user_id, reports_to, status) values
  ('${row(1)}', '${O1}', '${ANNA}', null, 'active'),
  ('${row(2)}', '${O1}', null, '${row(1)}', 'active'),
  ('${row(3)}', '${O1}', '${BEN}', '${row(2)}', 'active'),
  ('${row(4)}', '${O1}', null, '${row(3)}', 'active'),
  ('${row(5)}', '${O1}', '${CLEO}', '${row(3)}', 'active'),
  ('${row(6)}', '${O1}', '${GONE}', '${row(1)}', 'left'),
  ('${row(7)}', '${O1}', '${DAN}', '${row(6)}', 'active'),
  ('${row(8)}', '${O1}', '${EVE}', null, 'active'),
  ('${row(9)}', '${O1}', '${FINN}', '${row(8)}', 'active'),
  ('${row(23)}', '${O2}', '${CLEO}', null, 'active'),
  ('${row(21)}', '${O2}', null, '${row(23)}', 'active'),
  ${LONG.map((n) => `('${row(n)}', '${O1}', ${n === 100 ? `'${TOP}'` : "null"}, ${n === 100 ? "null" : `'${row(n - 1)}'`}, 'active')`).join(",\n  ")};
insert into public.staff (id, organization_id, user_id, reports_to, status, ends_on) values
  ('${row(30)}', '${O1}', '${PAST}', '${row(1)}', 'active', (now() at time zone 'UTC')::date - 1),
  ('${row(31)}', '${O1}', '${IVY}', '${row(30)}', 'active', null),
  ('${row(32)}', '${O1}', '${LAST}', '${row(1)}', 'active', (now() at time zone 'UTC')::date),
  ('${row(33)}', '${O1}', '${JO}', '${row(32)}', 'active', null);
update public.staff set reports_to = '${row(9)}' where id = '${row(8)}';
insert into public.absence_requests values
  ('${req(1)}', '${O1}', '${row(4)}'),
  ('${req(2)}', '${O1}', '${row(5)}'),
  ('${req(3)}', '${O1}', '${row(3)}'),
  ('${req(4)}', '${O1}', '${row(7)}'),
  ('${req(5)}', '${O1}', '${row(8)}'),
  ('${req(6)}', '${O1}', '${row(9)}'),
  ('${req(7)}', '${O1}', '${row(112)}'),
  ('${req(8)}', '${O1}', '${row(31)}'),
  ('${req(9)}', '${O1}', '${row(33)}'),
  ('${req(21)}', '${O2}', '${row(21)}');
insert into public.hour_sheets values
  ('${req(41)}', '${O1}', '${row(4)}'),
  ('${req(42)}', '${O1}', '${row(112)}'),
  ('${req(43)}', '${O1}', '${row(5)}');
`;

const TABLES = {
  absence: "public.absence_requests",
  absence_edges: "public.absence_requests",
  absence_typed: "public.absence_requests",
  hours: "public.hour_sheets",
} as const;
type Name = keyof typeof TABLES;
const NAMES: readonly Name[] = [
  "absence",
  "absence_edges",
  "absence_typed",
  "hours",
];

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

async function decides(who: string, name: Name, id: string): Promise<boolean> {
  const rows = await as<{ ok: boolean }>(
    who,
    `select permdock.permdock_${name}_decides($1) as ok`,
    [id],
  );
  return rows[0]?.ok === true;
}

async function decidesMany(
  who: string,
  name: Name,
  ids: readonly string[],
): Promise<string[]> {
  const rows = await as<{ ids: string[] }>(
    who,
    `select permdock.permdock_${name}_decides_many($1::uuid[]) as ids`,
    [ids],
  );
  return [...(rows[0]?.ids ?? [])].toSorted();
}

describe("approval deciders over a chain of rows", () => {
  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-approval-chain-"));
    try {
      const out = join(dir, "rls.sql");
      const result = await rlsGenerate(["--target", "sql", "--out", out], {
        cwd: join(HERE, "../fixtures/approval-deciders-chain"),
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
      ('ben-leave-only', $1, $3, $4, array['leave'], now() - interval '1 day', now() + interval '1 day'),
      ('ben-typed', $1, $5, $4, array['absence_request'], now() - interval '1 day', now() + interval '1 day'),
      ('ben-other', $1, $6, $4, array['hour_sheet'], now() - interval '1 day', now() + interval '1 day'),
      ('gone-away', $7, $9, $4, null, now() - interval '1 day', now() + interval '1 day'),
      ('past-away', $8, $9, $4, null, now() - interval '1 day', now() + interval '1 day')`,
      [BEN, COVER, NARROW, O1, TYPED, OTHER, GONE, PAST, STAND_IN],
    );
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("finds the deciders of a requester without a user account", async () => {
    const managers = [BEN, ANNA, COVER, NARROW];
    const chain: boolean[] = [];
    const edges: boolean[] = [];
    for (const who of managers) {
      chain.push(await decides(who, "absence", req(1)));
      edges.push(await decides(who, "absence_edges", req(1)));
    }
    expect(chain).toStrictEqual([true, true, true, true]);
    expect(edges).toStrictEqual([false, false, false, false]);
    expect(await decides(CLEO, "absence", req(1))).toBe(false);
    expect(await decidesMany(ANNA, "absence", [req(1)])).toStrictEqual([
      req(1),
    ]);
    expect(await decidesMany(ANNA, "absence_edges", [req(1)])).toStrictEqual(
      [],
    );
    expect(await decidesMany(BEN, "hours", [req(41)])).toStrictEqual([req(41)]);
  });

  it("walks past a manager without a user account", async () => {
    expect(await decides(ANNA, "absence", req(2))).toBe(true);
    expect(await decides(ANNA, "absence", req(3))).toBe(true);
    expect(await decides(ANNA, "absence_edges", req(2))).toBe(false);
    expect(await decides(BEN, "absence_edges", req(2))).toBe(true);
    expect(
      await decidesMany(ANNA, "absence", [req(2), req(3), req(5)]),
    ).toStrictEqual([req(2), req(3)].toSorted());
    expect(await decidesMany(ANNA, "hours", [req(43)])).toStrictEqual([
      req(43),
    ]);
  });

  it("never lets the requester decide, and walks past a manager who left", async () => {
    expect(await decides(BEN, "absence", req(3))).toBe(false);
    expect(await decides(GONE, "absence", req(4))).toBe(false);
    expect(await decides(ANNA, "absence", req(4))).toBe(true);
    expect(await decides(STAND_IN, "absence", req(4))).toBe(false);
    expect(await decidesMany(ANNA, "absence", [req(4)])).toStrictEqual([
      req(4),
    ]);
  });

  it("ends a manager on the day after the end date, and walks past them", async () => {
    expect(await decides(PAST, "absence", req(8))).toBe(false);
    expect(await decides(ANNA, "absence", req(8))).toBe(true);
    expect(await decides(STAND_IN, "absence", req(8))).toBe(false);
    expect(await decides(LAST, "absence", req(9))).toBe(true);
    expect(await decides(ANNA, "absence", req(9))).toBe(true);
  });

  it("counts a cover limited to the resource name the decider states", async () => {
    expect(await decides(TYPED, "absence_typed", req(2))).toBe(true);
    expect(await decides(TYPED, "absence", req(2))).toBe(false);
    expect(await decides(OTHER, "absence_typed", req(2))).toBe(false);
    expect(await decides(NARROW, "absence_typed", req(2))).toBe(false);
    expect(await decides(COVER, "absence_typed", req(2))).toBe(true);
  });

  it("ends a cycle and keeps a cover to its resource", async () => {
    expect(await decides(FINN, "absence", req(5))).toBe(true);
    expect(await decides(EVE, "absence", req(6))).toBe(true);
    expect(await decides(EVE, "absence", req(5))).toBe(false);
    expect(await decides(NARROW, "hours", req(41))).toBe(false);
    expect(await decides(COVER, "hours", req(41))).toBe(true);
  });

  it("walks as deep as depth allows", async () => {
    expect(await decides(TOP, "absence", req(7))).toBe(false);
    expect(await decides(TOP, "hours", req(42))).toBe(true);
    expect(await decidesMany(TOP, "hours", [req(41), req(42)])).toStrictEqual([
      req(42),
    ]);
  });

  it("walks only the request's tenant, for a member of it", async () => {
    expect(await decides(CLEO, "absence", req(21))).toBe(true);
    const outside = await as<{ ok: boolean }>(
      CLEO,
      "select permdock.permdock_absence_decides($1) as ok",
      [req(21)],
      [O1],
    );
    expect(outside[0]?.ok).toBe(false);
  });

  it("answers in the set form what the single form answers for each id", async () => {
    for (const name of NAMES) {
      const ids = (
        await started().admin.query<{ id: string }>(
          `select id from ${TABLES[name]}`,
        )
      ).rows.map((one) => one.id);
      for (const who of USERS) {
        const single: string[] = [];
        for (const id of ids) {
          if (await decides(who, name, id)) {
            single.push(id);
          }
        }
        expect(
          await decidesMany(who, name, ids),
          `${who} ${name}`,
        ).toStrictEqual(single.toSorted());
      }
    }
  });

  it("is closed to anon", async () => {
    const target = started();
    await expect(
      target.as({ role: "anon", settings: {} }, async () =>
        target.tester.query(
          "select permdock.permdock_absence_decides_many(array[]::uuid[])",
        ),
      ),
    ).rejects.toThrow(/permission denied/u);
  });
});
