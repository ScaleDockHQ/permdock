import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import {
  COVERS,
  DECIDES,
  O1,
  REQUESTS,
  STAFF,
  USERS,
  USER_NAMES,
  request,
  row,
  user,
} from "./approval-parity-vectors.ts";
import { startPostgres } from "./support/postgres.ts";
import { rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));

const quote = (value: string | null): string =>
  value === null ? "null" : `'${value}'`;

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
create table public.staff (
  id uuid primary key,
  organization_id uuid not null,
  user_id uuid,
  reports_to uuid references public.staff (id),
  status text not null default 'active',
  ends_on date
);
create table public.leave_requests (id uuid primary key, organization_id uuid not null, staff_id uuid not null references public.staff (id));
create table public.expense_claims (id uuid primary key, organization_id uuid not null, staff_id uuid not null references public.staff (id));
create table public.timesheets (id uuid primary key, organization_id uuid not null, staff_id uuid not null references public.staff (id));
insert into public.staff (id, organization_id, user_id, reports_to, status) values
${STAFF.map(([n, who, boss, status]) => `  ('${row(n)}', '${O1}', ${quote(who === null ? null : USERS[who])}, ${quote(boss === null ? null : row(boss))}, '${status}')`).join(",\n")};
${REQUESTS.map(([table, n, staff]) => `insert into public.${table} values ('${request(n)}', '${O1}', '${row(staff)}');`).join("\n")}
`;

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
): Promise<readonly T[]> {
  const target = started();
  return target.as(
    {
      role: "authenticated",
      settings: {
        "request.jwt.claims": JSON.stringify({
          sub: who,
          memberships: [{ scope: "tenant", id: O1, roles: ["admin"] }],
        }),
      },
    },
    async () => (await target.tester.query<T>(sql, values)).rows,
  );
}

async function decides(
  who: string,
  decider: string,
  id: string,
): Promise<boolean> {
  const rows = await as<{ ok: boolean }>(
    who,
    `select permdock.permdock_${decider}_decides($1) as ok`,
    [id],
  );
  return rows[0]?.ok === true;
}

async function decidesMany(
  who: string,
  decider: string,
  ids: readonly string[],
): Promise<string[]> {
  const rows = await as<{ ids: string[] }>(
    who,
    `select permdock.permdock_${decider}_decides_many($1::uuid[]) as ids`,
    [ids],
  );
  return [...(rows[0]?.ids ?? [])].toSorted();
}

/** `permdock_is_approver` as `who`, optionally for one permission key. */
async function isApprover(
  who: string,
  approvers: unknown,
  requester: string,
  permission?: string,
): Promise<boolean> {
  const rows = await as<{ ok: boolean }>(
    who,
    permission === undefined
      ? "select permdock.permdock_is_approver($1::jsonb, $2, $3, null) as ok"
      : "select permdock.permdock_is_approver_by_permission($1::jsonb, $2, $3, null, $4) as ok",
    permission === undefined
      ? [JSON.stringify(approvers), O1, requester]
      : [JSON.stringify(approvers), O1, requester, permission],
  );
  return rows[0]?.ok === true;
}

async function managesFor(
  who: string,
  requester: string,
  levels: number,
): Promise<boolean> {
  const { rows } = await started().admin.query<{ ok: boolean }>(
    "select permdock.permdock_manages_for($1, $2, $3, $4) as ok",
    [who, requester, levels, O1],
  );
  return rows[0]?.ok === true;
}

describe("approval covers and manager walks through one chain of rows", () => {
  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-approval-parity-"));
    try {
      const out = join(dir, "rls.sql");
      const result = await rlsGenerate(["--target", "sql", "--out", out], {
        cwd: join(HERE, "../fixtures/approval-parity"),
      });
      if (result.code !== 0) {
        throw new Error(`rls generate: ${JSON.stringify(result)}`);
      }
      db = await startPostgres([SETUP, readFileSync(out, "utf8")]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    for (const [delegator, delegate, permissions, ended] of COVERS) {
      await started().admin.query(
        `insert into permdock.approval_delegations (delegator, delegate, tenant, permissions, "from", "until")
         values ($1, $2, $3, $4, now() - interval '3 days', now() ${ended ? "- interval '1 day'" : "+ interval '1 day'"})`,
        [USERS[delegator], USERS[delegate], O1, permissions],
      );
    }
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
  });

  for (const vector of DECIDES) {
    it(`decides: ${vector.name}`, async () => {
      const id = request(vector.request);
      const deciding: string[] = [];
      for (const name of USER_NAMES) {
        const single = await decides(USERS[name], vector.decider, id);
        const many =
          (await decidesMany(USERS[name], vector.decider, [id])).length === 1;
        expect(many, `${name} set form`).toBe(single);
        if (single) {
          deciding.push(name);
        }
      }
      expect(deciding.toSorted()).toStrictEqual(
        [...vector.deciders].toSorted(),
      );
    });
  }

  it("never lets a requester decide their own request, whatever a cover says", async () => {
    for (const [decider, id] of [
      ["leave", request(2)],
      ["expense", request(2)],
      ["timesheet_unmapped", request(1)],
    ] as const) {
      expect(await decides(USERS.SELF, decider, id)).toBe(
        decider === "timesheet_unmapped",
      );
    }
    // Self covers Ben for every permission, so each of their own requests stays refused.
    for (const decider of ["leave", "expense"] as const) {
      expect(
        await decidesMany(USERS.SELF, decider, [request(2)]),
      ).toStrictEqual([]);
    }
  });

  it("walks the same rows for manager({ levels: 20 }) and a decider with depth 20 on a chart 25 rows deep", async () => {
    const leaf = USERS.LEAF;
    const t2 = request(2);
    for (const name of USER_NAMES) {
      expect(
        await managesFor(USERS[name], leaf, 20),
        `${name} at levels 20`,
      ).toBe(await decides(USERS[name], "timesheet", t2));
      expect(
        await managesFor(USERS[name], leaf, 24),
        `${name} at levels 24`,
      ).toBe(await decides(USERS[name], "timesheet_deep", t2));
    }
    expect(await managesFor(USERS.U20, leaf, 20)).toBe(true);
    expect(await managesFor(USERS.U21, leaf, 20)).toBe(false);
    expect(await managesFor(USERS.U21, leaf, 21)).toBe(true);
  });

  it("reaches through rows without an account in the row helpers as the deciders do", async () => {
    // Without covers, a user decides a request exactly when they manage the requester's row.
    const own = [
      "ANNA",
      "BEN",
      "CLEO",
      "EMP",
      "TOP",
      "U20",
      "U21",
      "LEAF",
    ] as const;
    for (const [table, n, staff] of REQUESTS) {
      const decider = table === "leave_requests" ? "leave" : undefined;
      if (decider === undefined) {
        continue;
      }
      for (const name of own) {
        const manages = await as<{ ok: boolean }>(
          USERS[name],
          "select permdock.permdock_manages_row($1) as ok",
          [row(staff)],
        );
        expect(
          await decides(USERS[name], decider, request(n)),
          `${name} on row ${String(staff)}`,
        ).toBe(manages[0]?.ok === true);
      }
    }
    const ids = async (who: string): Promise<string[]> =>
      (
        await as<{ id: string }>(
          who,
          "select permdock.permdock_managed_row_ids() as id",
        )
      )
        .map((one) => one.id)
        .toSorted();
    expect(await ids(USERS.ANNA)).toStrictEqual(
      [2, 3, 4, 5, 6, 7].map((n) => row(n)).toSorted(),
    );
    // The walk stops at depth 8, as the deciders' default does.
    expect(await ids(USERS.TOP)).toStrictEqual(
      [101, 102, 103, 104, 105, 106, 107, 108].map((n) => row(n)).toSorted(),
    );
    const users = await as<{ id: string }>(
      USERS.ANNA,
      "select permdock.permdock_managed_user_ids($1) as id",
      [O1],
    );
    expect(users.map((one) => one.id).toSorted()).toStrictEqual(
      [USERS.BEN, USERS.CLEO, USERS.EMP, USERS.SELF].toSorted(),
    );
    const accessible = await as<{ id: string }>(
      USERS.BEN,
      "select permdock.permdock_accessible_row_ids('timeOff.approve') as id",
    );
    expect(accessible.map((one) => one.id)).toContain(row(3));
    expect(accessible.map((one) => one.id)).toContain(row(6));
  });

  it("lists the approvers of a requester through rows without an account", async () => {
    const plain = await as<{ id: string }>(
      USERS.ANNA,
      "select permdock.permdock_request_approver_ids($1, $2, null::text) as id",
      [USERS.EMP, O1],
    );
    expect(plain.map((one) => one.id).toSorted()).toStrictEqual(
      [USERS.ANNA, USERS.BEN, USERS.ALL_COVER, USERS.SELF].toSorted(),
    );
    const expense = await as<{ id: string }>(
      USERS.ANNA,
      "select permdock.permdock_request_approver_ids_by_permission($1, $2, null::text, 'expense.approve') as id",
      [USERS.EMP, O1],
    );
    expect(expense.map((one) => one.id).toSorted()).toStrictEqual(
      [
        USERS.ANNA,
        USERS.BEN,
        USERS.ALL_COVER,
        USERS.SELF,
        USERS.EXPENSE_COVER,
      ].toSorted(),
    );
  });

  it("honours a cover's permissions in permdock_is_approver when the caller names the permission", async () => {
    const approvers = { kind: "manager", levels: 2 };
    const emp = USERS.EMP;
    expect(await isApprover(USERS.BEN, approvers, emp)).toBe(true);
    expect(await isApprover(USERS.ALL_COVER, approvers, emp)).toBe(true);
    expect(await isApprover(USERS.ENDED_COVER, approvers, emp)).toBe(false);
    // The four-argument form counts only a cover for every permission.
    expect(await isApprover(USERS.EXPENSE_COVER, approvers, emp)).toBe(false);
    expect(
      await isApprover(USERS.EXPENSE_COVER, approvers, emp, "expense.approve"),
    ).toBe(true);
    expect(
      await isApprover(USERS.EXPENSE_COVER, approvers, emp, "timeOff.approve"),
    ).toBe(false);
    expect(
      await isApprover(USERS.LEAVE_COVER, approvers, emp, "timeOff.approve"),
    ).toBe(true);
    expect(
      await isApprover(USERS.LEAVE_COVER, approvers, emp, "expense.approve"),
    ).toBe(false);
    // The requester is never their own approver through a cover.
    expect(await isApprover(USERS.SELF, approvers, USERS.SELF)).toBe(false);
    expect(
      await isApprover(USERS.SELF, approvers, USERS.SELF, "expense.approve"),
    ).toBe(false);
    expect(await isApprover(USERS.SELF, approvers, emp)).toBe(true);
  });

  it("honours a cover's permissions in the approver sets when the request names the permission", async () => {
    const requests = (permission?: string): string =>
      JSON.stringify([
        {
          id: "r1",
          kind: "leave",
          tenant: O1,
          requester: USERS.EMP,
          ...(permission === undefined ? {} : { permission }),
        },
      ]);
    const kinds = JSON.stringify({ leave: { kind: "manager", levels: 2 } });
    const ids = async (who: string, permission?: string): Promise<string[]> =>
      (
        await as<{ id: string }>(
          who,
          "select permdock.permdock_approver_request_ids($1::jsonb, $2::jsonb) as id",
          [requests(permission), kinds],
        )
      ).map((one) => one.id);
    expect(await ids(USERS.BEN)).toStrictEqual(["r1"]);
    expect(await ids(USERS.ALL_COVER)).toStrictEqual(["r1"]);
    // A cover limited to a permission counts only for a request that names it.
    expect(await ids(USERS.EXPENSE_COVER)).toStrictEqual([]);
    expect(await ids(USERS.EXPENSE_COVER, "expense.approve")).toStrictEqual([
      "r1",
    ]);
    expect(await ids(USERS.EXPENSE_COVER, "timeOff.approve")).toStrictEqual([]);
    expect(await ids(USERS.LEAVE_COVER, "timeOff.approve")).toStrictEqual([
      "r1",
    ]);
    expect(await ids(USERS.ENDED_COVER, "expense.approve")).toStrictEqual([]);

    const delegators = async (
      who: string,
      permission: string,
    ): Promise<string[]> =>
      (
        await as<{ id: string }>(
          who,
          "select permdock.permdock_approver_for_ids($1, $2, $3) as id",
          [O1, "leave", permission],
        )
      )
        .map((one) => one.id)
        .toSorted();
    expect(
      await delegators(USERS.EXPENSE_COVER, "expense.approve"),
    ).toStrictEqual([USERS.BEN, USERS.EXPENSE_COVER].toSorted());
    expect(
      await delegators(USERS.EXPENSE_COVER, "timeOff.approve"),
    ).toStrictEqual([USERS.EXPENSE_COVER]);
    const plain = await as<{ id: string }>(
      USERS.EXPENSE_COVER,
      "select permdock.permdock_approver_for_ids($1, $2) as id",
      [O1, "leave"],
    );
    expect(plain.map((one) => one.id)).toStrictEqual([USERS.EXPENSE_COVER]);
  });

  it("knows every user the vectors name", () => {
    expect(user(1)).toBe(USERS.ANNA);
    expect(new Set(Object.values(USERS)).size).toBe(USER_NAMES.length);
  });
});
