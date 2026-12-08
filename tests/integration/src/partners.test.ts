import { PGlite } from "@electric-sql/pglite";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { testRlsParity } from "permdock/testing";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { permissions, policy } from "../fixtures/partners/policy.ts";
import { run } from "./support/cli-run.ts";
import { hookGenerate, rlsGenerate } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/partners");

const P1 = "10000000-0000-4000-8000-000000000001";
const T1 = "20000000-0000-4000-8000-000000000001";
const T2 = "20000000-0000-4000-8000-000000000002";
const T3 = "20000000-0000-4000-8000-000000000003";
const PAT = "30000000-0000-4000-8000-000000000001";
const SAM = "30000000-0000-4000-8000-000000000002";
const UMA = "30000000-0000-4000-8000-000000000003";
const ROOT = "30000000-0000-4000-8000-000000000004";
const NEW_MEMBER = "30000000-0000-4000-8000-000000000005";
const INV_T1 = "40000000-0000-4000-8000-000000000001";
const INV_T2 = "40000000-0000-4000-8000-000000000002";
const INV_T3 = "40000000-0000-4000-8000-000000000003";
const SESS_1 = "50000000-0000-4000-8000-000000000001";

const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role service_role nologin;
create role supabase_auth_admin nologin;
create schema auth;
create table auth.users (id uuid primary key);
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
create function auth.role() returns text language sql stable as $$
  select auth.jwt() ->> 'role'
$$;
grant usage on schema auth to authenticated, anon;
grant execute on all functions in schema auth to authenticated, anon;
grant usage on schema public to authenticated, anon;
insert into auth.users (id) values
  ('${PAT}'), ('${SAM}'), ('${UMA}'), ('${ROOT}'), ('${NEW_MEMBER}');

-- Lightweight pgTAP shim that raises an exception on any failed assertion so
-- supabase/tests/partners.test.sql runs verbatim in PGlite.
create function public.plan(n int) returns text language sql as $$ select '1..' || n::text $$;
create function public.finish() returns setof text language sql as $$ select 'ok'::text $$;
create function public.ok(cond boolean, descr text default '') returns text language plpgsql as $$
begin
  if cond is not true then
    raise exception 'pgTAP ok failed: %', descr;
  end if;
  return 'ok - ' || descr;
end;
$$;
create function public.is(have anyelement, want anyelement, descr text default '') returns text language plpgsql as $$
begin
  if have is distinct from want then
    raise exception 'pgTAP is failed (%): got %, expected %', descr, have, want;
  end if;
  return 'ok - ' || descr;
end;
$$;
create function public.bag_eq(have_sql text, want_sql text, descr text default '') returns text language plpgsql as $$
declare
  have_arr text[];
  want_arr text[];
begin
  execute format('select coalesce(array_agg(t::text order by t::text), ''{}'') from (%s) t', have_sql) into have_arr;
  execute format('select coalesce(array_agg(t::text order by t::text), ''{}'') from (%s) t', want_sql) into want_arr;
  if have_arr is distinct from want_arr then
    raise exception 'pgTAP bag_eq failed (%): got %, expected %', descr, have_arr, want_arr;
  end if;
  return 'ok - ' || descr;
end;
$$;
grant execute on function public.plan(int), public.finish(), public.ok(boolean, text), public.is(anyelement, anyelement, text), public.bag_eq(text, text, text) to authenticated, anon;
`;

const SEED = `
insert into public.partners (id, name, slug) values ('${P1}', 'Partner One', 'partner-one');
insert into public.organizations (id, name, slug, partner_id) values
  ('${T1}', 'Tenant One', 'tenant-one', '${P1}'),
  ('${T2}', 'Tenant Two', 'tenant-two', '${P1}'),
  ('${T3}', 'Tenant Three', 'tenant-three', null);
insert into public.partner_members (partner_id, user_id, role) values
  ('${P1}', '${PAT}', 'partner_owner'),
  ('${P1}', '${SAM}', 'partner_support');
insert into public.organization_users (organization_id, user_id, role) values
  ('${T1}', '${UMA}', 'org_owner'),
  ('${T3}', '${UMA}', 'org_owner');
insert into public.user_roles (user_id, role) values
  ('${UMA}', 'platform_auditor'),
  ('${ROOT}', 'platform_admin');
insert into public.invoices (id, organization_id, amount_cents) values
  ('${INV_T1}', '${T1}', 1000),
  ('${INV_T2}', '${T2}', 2000),
  ('${INV_T3}', '${T3}', 3000);
insert into public.support_sessions (id, actor_id, target_id, tenant_id, session_kind, grant_ref, expires_at) values
  ('${SESS_1}', '${SAM}', '${UMA}', '${T1}', 'reseller_support', 'partners/${P1}', now() + interval '1 hour');

grant select, insert, update, delete on public.invoices to authenticated;
grant select on public.partner_members to authenticated;
`;

describe("managing-party scope (partners) plain Supabase integration", () => {
  const dir = mkdtempSync(join(tmpdir(), "permdock-partners-"));
  let lite: PGlite | undefined;
  let rlsSql = "";

  beforeAll(async () => {
    const sqlPath = join(dir, "rls.sql");
    const hookPath = join(dir, "hook.sql");
    const generated = await rlsGenerate(["--target", "sql", "--out", sqlPath], {
      cwd: FIXTURE,
    });
    if (generated.code !== 0) {
      throw new Error(
        `generate --only rls: ${generated.stdout}${generated.stderr}`,
      );
    }
    const hookResult = await hookGenerate(["--out", hookPath], {
      cwd: FIXTURE,
    });
    if (hookResult.code !== 0) {
      throw new Error(
        `generate --only supabaseHook: ${hookResult.stdout}${hookResult.stderr}`,
      );
    }
    rlsSql = readFileSync(sqlPath, "utf8");
    const migrationSql = readFileSync(
      join(FIXTURE, "supabase/migrations/20260101000000_schema.sql"),
      "utf8",
    );
    lite = new PGlite();
    await lite.exec(SETUP);
    await lite.exec(migrationSql);
    await lite.exec(rlsSql);
    await lite.exec(readFileSync(hookPath, "utf8"));
    await lite.exec(SEED);
  }, 120_000);

  afterAll(async () => {
    rmSync(dir, { recursive: true, force: true });
    await lite?.close();
  });

  it("emits rls verify --kind pgtap script from rls.fixtures.json", async () => {
    const out = join(dir, "generated_partners.test.sql");
    const res = await run(
      [
        "rls",
        "verify",
        "--kind",
        "pgtap",
        "--fixtures",
        join(FIXTURE, "rls.fixtures.json"),
        "--out",
        out,
      ],
      { cwd: FIXTURE },
    );
    expect(res.code).toBe(0);
    const script = readFileSync(out, "utf8");
    expect(script).toContain('select "id" from "invoices"');
  });

  it("passes every assertion in supabase/tests/partners.test.sql", async () => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    const pgtap = readFileSync(
      join(FIXTURE, "supabase/tests/partners.test.sql"),
      "utf8",
    );
    await lite.exec(pgtap);
  });

  it("agrees with TypeScript can() under testRlsParity for partner separation and tenant-bound support sessions", async () => {
    if (lite === undefined) {
      throw new Error("PermDock: PGlite did not start");
    }
    const db = lite;
    const report = await testRlsParity(policy, {
      dialect: "supabase",
      fixtures: [
        {
          name: "Pat (partner_owner P1) cannot read T1 invoice",
          subject: {
            id: PAT,
            memberships: [
              { scope: "partner", id: P1, roles: ["partner_owner"] },
            ],
          },
          permission: permissions.invoice.read,
          row: { id: INV_T1, organization_id: T1 },
          table: "invoices",
        },
        {
          name: "Uma (org_owner T1, T3) reads T1 invoice",
          subject: {
            id: UMA,
            tenant: T1,
            memberships: [
              { scope: "organization", id: T1, roles: ["org_owner"] },
              { scope: "organization", id: T3, roles: ["org_owner"] },
            ],
          },
          permission: permissions.invoice.read,
          row: { id: INV_T1, organization_id: T1 },
          table: "invoices",
        },
        {
          name: "Uma as Sam (reseller_support bound to T1) reads T1 invoice",
          subject: {
            id: UMA,
            tenant: T1,
            memberships: [
              { scope: "organization", id: T1, roles: ["org_owner"] },
              { scope: "organization", id: T3, roles: ["org_owner"] },
            ],
            actor: {
              kind: "support",
              id: SAM,
              sessionId: SESS_1,
              sessionKind: "reseller_support",
              tenant: T1,
              grantRef: `partners/${P1}`,
            },
          },
          permission: permissions.invoice.read,
          row: { id: INV_T1, organization_id: T1 },
          table: "invoices",
        },
        {
          name: "Uma as Sam (reseller_support bound to T1) cannot read T3 invoice",
          subject: {
            id: UMA,
            tenant: T3,
            memberships: [
              { scope: "organization", id: T1, roles: ["org_owner"] },
              { scope: "organization", id: T3, roles: ["org_owner"] },
            ],
            actor: {
              kind: "support",
              id: SAM,
              sessionId: SESS_1,
              sessionKind: "reseller_support",
              tenant: T1,
              grantRef: `partners/${P1}`,
            },
          },
          permission: permissions.invoice.read,
          row: { id: INV_T3, organization_id: T3 },
          table: "invoices",
        },
      ],
      query: async (sql, values) => {
        try {
          const result = await db.query<Record<string, unknown>>(
            sql,
            values === undefined ? undefined : [...values],
          );
          return {
            rows: result.rows,
            rowCount:
              result.rows.length > 0
                ? result.rows.length
                : (result.affectedRows ?? 0),
          };
        } catch (error) {
          const code =
            error !== null &&
            typeof error === "object" &&
            "code" in error &&
            typeof error.code === "string"
              ? error.code
              : undefined;
          if (code === "42501") {
            return { rows: [], rowCount: 0, code };
          }
          throw error;
        }
      },
    });
    expect(
      report.results.map((entry) => [
        entry.name,
        entry.granted,
        entry.database,
        entry.ok,
      ]),
    ).toStrictEqual([
      [
        "Pat (partner_owner P1) cannot read T1 invoice",
        false,
        "filtered",
        true,
      ],
      ["Uma (org_owner T1, T3) reads T1 invoice", true, "allowed", true],
      [
        "Uma as Sam (reseller_support bound to T1) reads T1 invoice",
        true,
        "allowed",
        true,
      ],
      [
        "Uma as Sam (reseller_support bound to T1) cannot read T3 invoice",
        false,
        "filtered",
        true,
      ],
    ]);
    expect(report.ok).toBe(true);
  });
});
