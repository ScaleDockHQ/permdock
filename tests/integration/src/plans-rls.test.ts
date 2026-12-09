import type { RlsParityFixture } from "permdock/testing";

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { getPermDockSync } from "permdock";
import { expandMemberships, subjectFromSupabase } from "permdock/supabase";
import { testRlsParity } from "permdock/testing";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { Postgres } from "./support/postgres.ts";

import { permissions, policy } from "../fixtures/plans/policy.ts";
import { startPostgres } from "./support/postgres.ts";
import { generated } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));

const ACME = "10000000-0000-4000-8000-000000000001";
const STABLE = "10000000-0000-4000-8000-000000000002";
const ALICE = "00000000-0000-4000-8000-0000000000a1";
const BOB = "00000000-0000-4000-8000-0000000000b1";
const HORSE_STABLE = "20000000-0000-4000-8000-000000000001";
const HORSE_ACME = "20000000-0000-4000-8000-000000000002";

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role supabase_auth_admin nologin;
create role service_role nologin;
grant authenticated, anon, supabase_auth_admin, service_role to tester;
create schema auth;
create table auth.users (id uuid primary key, raw_app_meta_data jsonb not null default '{}');
create function auth.uid() returns uuid language sql stable as $$
  select nullif(current_setting('request.jwt.claims', true)::jsonb ->> 'sub', '')::uuid
$$;
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
grant usage on schema auth to supabase_auth_admin, authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
grant select on auth.users to supabase_auth_admin;
grant usage on schema public to authenticated, anon;
insert into auth.users (id) values ('${ALICE}'), ('${BOB}');
create table memberships (
  user_id uuid not null, scope text not null, scope_id uuid not null, role text
);
create table organization_plans (
  organization_id uuid not null, plan text not null, expires_at timestamptz
);
create table horse (id uuid primary key default gen_random_uuid(), organization_id uuid not null);
create table project (id uuid primary key default gen_random_uuid(), organization_id uuid not null);
alter table horse enable row level security;
alter table project enable row level security;
grant select, insert on horse, project to authenticated;
insert into memberships values
  ('${ALICE}', 'organization', '${STABLE}', 'member'),
  ('${BOB}', 'organization', '${ACME}', 'member');
insert into organization_plans values ('${STABLE}', 'stable', null);
insert into horse (id, organization_id) values ('${HORSE_STABLE}', '${STABLE}'), ('${HORSE_ACME}', '${ACME}');
insert into project (organization_id) values ('${STABLE}'), ('${ACME}');
`;

type Claims = Record<string, unknown>;

function baseClaims(user: string): Claims {
  return {
    aud: "authenticated",
    exp: 1_900_000_000,
    iat: 1_899_996_400,
    sub: user,
    role: "authenticated",
    session_id: "11111111-2222-4333-8444-555555555555",
    is_anonymous: false,
    app_metadata: {},
    user_metadata: {},
  };
}

/**
 * The same acceptance checks in both modes: a member of the organization that
 * holds the plan reads and writes the gated table, a member of another
 * organization with the same role gets no rows and cannot insert, and `can()`
 * answers the same.
 */
function suite(mode: "jwt" | "database"): void {
  describe(`plan grantees in RLS, ${mode} mode`, () => {
    let db: Postgres | undefined;
    const target = (): Postgres => {
      if (db === undefined) {
        throw new Error("PermDock: Postgres was not started");
      }
      return db;
    };

    beforeAll(async () => {
      const [helpers, hook, policies] = await generated(
        [
          "rls",
          "generate",
          "--target",
          "sql",
          "--schemas",
          "migrations",
          "--split",
          "helpers,hook,policies",
          "--out",
          "{dir}/{part}.sql",
        ],
        ["helpers.sql", "hook.sql", "policies.sql"],
        { cwd: join(HERE, "../fixtures/plans", mode) },
      );
      db = await startPostgres([
        SETUP,
        helpers ?? "",
        hook ?? "",
        policies ?? "",
      ]);
    }, 180_000);

    afterAll(async () => {
      await db?.stop();
    });

    /**
     * What Supabase Auth hands the request: the token the hook minted in `jwt`
     * mode.
     */
    const token = async (user: string): Promise<Claims> => {
      const result = await target().admin.query<{ event: { claims: Claims } }>(
        "select permdock.custom_access_token_hook($1::jsonb) as event",
        [JSON.stringify({ user_id: user, claims: baseClaims(user) })],
      );
      return result.rows[0]?.event.claims ?? baseClaims(user);
    };

    const horses = async (claims: Claims): Promise<string[]> =>
      target().as(
        {
          role: "authenticated",
          settings: { "request.jwt.claims": JSON.stringify(claims) },
        },
        async () =>
          (
            await target().tester.query<{ organization_id: string }>(
              "select organization_id from horse order by organization_id",
            )
          ).rows.map((row) => row.organization_id),
      );

    const insertHorse = async (
      claims: Claims,
      organization: string,
    ): Promise<string | null> =>
      target().as(
        {
          role: "authenticated",
          settings: { "request.jwt.claims": JSON.stringify(claims) },
        },
        async () => {
          try {
            await target().tester.query(
              "insert into horse (organization_id) values ($1)",
              [organization],
            );
            return null;
          } catch (cause) {
            return cause instanceof Error ? cause.message : String(cause);
          }
        },
      );

    const canRead = (claims: Claims, organization: string): boolean =>
      getPermDockSync(policy, subjectFromSupabase(claims)).can(
        permissions.horse.read,
        { id: "h", organization_id: organization },
      );

    it("lets a member of the organization with the plan read and insert", async () => {
      const alice = await token(ALICE);
      expect(await horses(alice)).toStrictEqual([STABLE]);
      expect(await insertHorse(alice, STABLE)).toBeNull();
    });

    it("gives another organization's member no rows and no insert", async () => {
      const bob = await token(BOB);
      expect(await horses(bob)).toStrictEqual([]);
      expect(await insertHorse(bob, ACME)).toMatch(/row-level security/u);
    });

    it("keeps the ungated table readable by both", async () => {
      for (const user of [ALICE, BOB]) {
        const claims = await token(user);
        const rows = await target().as(
          {
            role: "authenticated",
            settings: { "request.jwt.claims": JSON.stringify(claims) },
          },
          async () =>
            (await target().tester.query("select 1 from project")).rowCount,
        );
        expect(rows).toBe(1);
      }
    });

    it("agrees with can(), decide and the snapshot for every member and row", async () => {
      const member = (
        id: string,
        organization: string,
        held: readonly string[],
      ): RlsParityFixture["subject"] => ({
        id,
        tenant: organization,
        roles: [],
        memberships: [
          {
            scope: "organization",
            id: organization,
            roles: ["member"],
            ...(held.length === 0 ? {} : { plans: held }),
          },
        ],
      });
      const people = [
        { name: "alice", subject: member(ALICE, STABLE, ["stable"]) },
        { name: "bob", subject: member(BOB, ACME, []) },
      ];
      const rows = [
        { id: HORSE_STABLE, organization_id: STABLE },
        { id: HORSE_ACME, organization_id: ACME },
      ];
      const fixtures: RlsParityFixture[] = people.flatMap(({ name, subject }) =>
        rows.map((row) => ({
          name: `${name} horse.read in ${row.organization_id}`,
          subject,
          permission: permissions.horse.read,
          row,
          table: "horse",
        })),
      );
      const query = async (sql: string, params?: readonly unknown[]) => {
        try {
          const result = await target().tester.query(
            sql,
            params === undefined ? undefined : [...params],
          );
          return { rows: result.rows, rowCount: result.rowCount ?? 0 };
        } catch (error) {
          const code =
            error !== null && typeof error === "object" && "code" in error
              ? String(error.code)
              : undefined;
          if (code === "42501") {
            return { rows: [], rowCount: 0, code };
          }
          throw error;
        }
      };
      const report = await testRlsParity(policy, {
        dialect: "supabase",
        fixtures,
        query,
        snapshot: true,
      });
      expect(report.results.filter((item) => !item.ok)).toStrictEqual([]);
      const granted = report.results
        .filter((item) => item.granted)
        .map((item) => item.name);
      // Inserts are covered above: the parity runner inserts the id column alone.
      expect(granted).toStrictEqual([`alice horse.read in ${STABLE}`]);
      if (mode === "jwt") {
        // The hook wrote the plans of the member's own tenant, and no one else's.
        const alice = await token(ALICE);
        // SAFETY: expandMemberships returns the claim's entries as objects, each with an optional plans list.
        const entries = expandMemberships(alice["memberships"]) as {
          plans?: string[];
        }[];
        expect(entries.map((entry) => entry.plans)).toStrictEqual([["stable"]]);
        expect(canRead(alice, STABLE)).toBe(true);
        expect(canRead(await token(BOB), ACME)).toBe(false);
      }
    });

    it("runs tenants_with_plan once per statement, however many rows it filters", async () => {
      const admin = target().admin;
      await admin.query(
        `insert into horse (organization_id) select '${STABLE}' from generate_series(1, 300)`,
      );
      try {
        const alice = await token(ALICE);
        // The superuser connection may set track_functions; RLS still applies after set role.
        const client = admin;
        await client.query("begin");
        let calls: (number | null)[];
        try {
          await client.query("set local track_functions = 'all'");
          await client.query("set local role authenticated");
          await client.query(
            "select set_config('request.jwt.claims', $1, true)",
            [JSON.stringify(alice)],
          );
          const rows = await client.query("select id from horse");
          const stats = await client.query<{ calls: string }>(
            "select coalesce(sum(calls), 0)::text as calls from pg_stat_xact_user_functions where funcname = 'tenants_with_plan'",
          );
          calls = [rows.rowCount, Number(stats.rows[0]?.calls)];
        } finally {
          await client.query("rollback");
        }
        expect(calls).toStrictEqual([301, 1]);
      } finally {
        await admin.query(
          `delete from horse where id not in ('${HORSE_STABLE}', '${HORSE_ACME}')`,
        );
      }
    });

    it("holds no plan whose row has expired, and none the policy does not declare", async () => {
      const admin = target().admin;
      await admin.query(
        `insert into organization_plans values ('${ACME}', 'stable', now() - interval '1 day'), ('${ACME}', 'ghost', null)`,
      );
      try {
        const bob = await token(BOB);
        expect(await horses(bob)).toStrictEqual([]);
        const ghost = await target().as(
          {
            role: "authenticated",
            settings: { "request.jwt.claims": JSON.stringify(bob) },
          },
          async () =>
            (
              await target().tester.query(
                "select * from permdock.tenants_with_plan('ghost')",
              )
            ).rowCount,
        );
        expect(ghost).toBe(0);
      } finally {
        await admin.query(
          `delete from organization_plans where organization_id = '${ACME}'`,
        );
      }
    });

    it.runIf(mode === "jwt")(
      "keeps a token with plan entries inside the claim budget and truncates rather than overflow",
      async () => {
        const admin = target().admin;
        await admin.query("set session_replication_role = replica");
        await admin.query(
          `insert into memberships select '${ALICE}', 'organization', gen_random_uuid(), 'member' from generate_series(1, 40)`,
        );
        await admin.query(
          `insert into organization_plans select scope_id, p from memberships, unnest(array['stable', 'retail']) p where user_id = '${ALICE}' and scope_id <> '${STABLE}'`,
        );
        await admin.query("set session_replication_role = origin");
        try {
          const claims = await token(ALICE);
          const counted = ["roles", "user_role", "memberships", "authz_ver"]
            .map((key) => JSON.stringify(claims[key] ?? "").length)
            .reduce((total, bytes) => total + bytes, 0);
          // 384 bytes is the default budget (supabaseMembershipsBudget).
          expect(counted).toBeLessThanOrEqual(384);
          expect(claims["memberships_truncated"]).toBe(true);
          // SAFETY: expandMemberships returns the claim's entries as objects, each with an optional plans list.
          const kept = expandMemberships(claims["memberships"]) as {
            plans?: string[];
          }[];
          expect(kept.length).toBeGreaterThan(0);
          for (const entry of kept) {
            expect(entry.plans?.length ?? 2).toBeGreaterThanOrEqual(1);
          }
          process.stderr.write(
            `PLANS-BUDGET kept=${String(kept.length)} of 41 counted=${String(counted)} bytes budget=384\n`,
          );
        } finally {
          await admin.query(
            `delete from organization_plans where organization_id <> '${STABLE}' and organization_id not in ('${ACME}')`,
          );
          await admin.query(
            `delete from memberships where user_id = '${ALICE}' and scope_id <> '${STABLE}'`,
          );
        }
      },
    );

    it("turns the module off: the next statement in database mode, the next token in jwt mode", async () => {
      const admin = target().admin;
      const before = await token(ALICE);
      const version = async (): Promise<number> =>
        Number(
          (
            await admin.query<{ version: string }>(
              `select coalesce(max(version), 0) as version from permdock.permdock_authz_version where user_id = '${ALICE}'`,
            )
          ).rows[0]?.version ?? 0,
        );
      const bumped = await version();
      await admin.query(
        `delete from organization_plans where organization_id = '${STABLE}'`,
      );
      try {
        if (mode === "database") {
          // No new token: the very next statement already refuses.
          expect(await horses(before)).toStrictEqual([]);
          expect(await insertHorse(before, STABLE)).toMatch(
            /row-level security/u,
          );
          return;
        }
        expect(await version()).toBeGreaterThan(bumped);
        // The token in hand keeps its plans until it is replaced.
        expect(await horses(before)).toStrictEqual([STABLE]);
        const after = await token(ALICE);
        expect(after["authz_ver"]).not.toBe(before["authz_ver"]);
        expect(await horses(after)).toStrictEqual([]);
        expect(canRead(after, STABLE)).toBe(false);
        expect(await insertHorse(after, STABLE)).toMatch(/row-level security/u);
      } finally {
        await admin.query(
          `insert into organization_plans values ('${STABLE}', 'stable', null)`,
        );
      }
      expect(await horses(await token(ALICE))).toStrictEqual([STABLE]);
    });
  });
}

suite("jwt");
suite("database");
