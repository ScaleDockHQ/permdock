import type { RlsParityFixture } from "permdock/testing";

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { testRlsParity } from "permdock/testing";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { permissions } from "../fixtures/clock/permissions.ts";
import { policy } from "../fixtures/clock/policy.ts";
import { run } from "./support/cli-run.ts";
import { startPostgres } from "./support/postgres.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/clock");

const DIALECTS = ["supabase", "neon", "guc"] as const;

const AUTH = {
  supabase: `
create schema auth;
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
`,
  neon: `
create schema auth;
create function auth.session() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.user_id() returns text language sql stable as $$
  select auth.session() ->> 'sub'
$$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
`,
  guc: "",
} as const;

const HOUR = 3_600_000;
const iso = (offsetHours: number): string =>
  new Date(Date.now() + offsetHours * HOUR).toISOString();
const day = (offsetDays: number): string =>
  new Date(Date.now() + offsetDays * 24 * HOUR).toISOString().slice(0, 10);

const ROLES = `
create role authenticated nologin;
create role anon nologin;
create role anonymous nologin;
grant authenticated to tester;
grant usage on schema public to authenticated, anon;
`;

function setup(): string {
  return `
create table booking (id text primary key, "startsAt" timestamptz not null);
create table invoice (id text primary key, "retainUntil" date not null);
insert into booking values
  ('b-25', now() + interval '25 hours'),
  ('b-23', now() + interval '23 hours');
insert into invoice values
  ('i-held', current_date + 1),
  ('i-free', current_date - 1);
grant select, update on booking to authenticated;
grant select, delete on invoice to authenticated;
`;
}

describe.each(DIALECTS)("RLS parity for clock conditions on %s", (dialect) => {
  let db: Postgres | undefined;
  let generated = "";

  beforeAll(async () => {
    const dir = mkdtempSync(join(tmpdir(), "permdock-clock-"));
    const out = join(dir, "rls.sql");
    const result = await run(
      [
        "rls",
        "generate",
        "--target",
        "sql",
        "--dialect",
        dialect,
        "--out",
        out,
      ],
      { cwd: FIXTURE },
    );
    if (result.code !== 0) {
      throw new Error(`rls generate: ${result.stdout}${result.stderr}`);
    }
    generated = readFileSync(out, "utf8");
    rmSync(dir, { recursive: true, force: true });
    db = await startPostgres([ROLES, AUTH[dialect], setup(), generated]);
  }, 120_000);

  afterAll(async () => {
    await db?.stop();
  });

  it("compiles the window to a now() interval and never service_role", () => {
    expect(generated).toContain("now() + interval '24 hours'");
    expect(generated).toContain("now()");
    expect(generated).not.toMatch(/service_role/iu);
  });

  it("agrees with can() at 25 and 23 hours, and under the retention deny", async () => {
    if (db === undefined) {
      throw new Error("PermDock: Postgres was not started");
    }
    const client = db.tester;
    const customer = {
      id: "00000000-0000-4000-8000-0000000000c1",
      roles: ["customer"],
    };
    const clerk = {
      id: "00000000-0000-4000-8000-0000000000c2",
      roles: ["clerk"],
    };
    const fixtures: RlsParityFixture[] = [
      {
        name: "cancel at 25 hours",
        subject: customer,
        permission: permissions.booking.update,
        row: { id: "b-25", startsAt: iso(25) },
        table: "booking",
      },
      {
        name: "cancel at 23 hours",
        subject: customer,
        permission: permissions.booking.update,
        row: { id: "b-23", startsAt: iso(23) },
        table: "booking",
      },
      {
        name: "delete a held invoice",
        subject: clerk,
        permission: permissions.invoice.delete,
        row: { id: "i-held", retainUntil: day(1) },
        table: "invoice",
      },
      {
        name: "delete a released invoice",
        subject: clerk,
        permission: permissions.invoice.delete,
        row: { id: "i-free", retainUntil: day(-1) },
        table: "invoice",
      },
    ];
    const report = await testRlsParity(policy, {
      dialect,
      snapshot: true,
      now: { epochMilliseconds: Date.now() },
      fixtures,
      query: async (sql, values) => {
        const result = await client.query(
          sql,
          values === undefined ? undefined : [...values],
        );
        return { rows: result.rows, rowCount: result.rowCount ?? 0 };
      },
    });
    expect(
      report.results.map((item) => [item.name, item.granted, item.database]),
    ).toStrictEqual([
      ["cancel at 25 hours", true, "allowed"],
      ["cancel at 23 hours", false, "filtered"],
      ["delete a held invoice", false, "filtered"],
      ["delete a released invoice", true, "allowed"],
    ]);
    expect(report.ok).toBe(true);
  });
});
