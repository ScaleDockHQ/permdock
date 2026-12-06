import { PGlite } from "@electric-sql/pglite";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { expandMemberships } from "permdock/supabase";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { rlsAndHook } from "./support/rls.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "../fixtures/named-scopes/suspended-in-sources");

const OWNER = "00000000-0000-4000-8000-000000000011";
const STAFF = "00000000-0000-4000-8000-000000000012";
const VIEWER = "00000000-0000-4000-8000-000000000013";
const DISABLED = "00000000-0000-4000-8000-000000000014";
const MIXED = "00000000-0000-4000-8000-000000000015";
const USERS = [OWNER, STAFF, VIEWER, DISABLED, MIXED];

type Claims = Record<string, unknown>;

// Organization B is suspended; customer C sits inside it. DISABLED holds only
// a disabled staff row in T; MIXED also has a live contact row in T.
const SETUP = `
create role authenticated nologin;
create role anon nologin;
create role supabase_auth_admin nologin;
create schema auth;
create table auth.users (id uuid primary key, raw_app_meta_data jsonb not null default '{}');
grant select on auth.users to supabase_auth_admin;
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb
$$;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(auth.jwt() ->> 'sub', '')::uuid
$$;
grant usage on schema auth to authenticated, anon, supabase_auth_admin;
grant execute on all functions in schema auth to authenticated, anon, supabase_auth_admin;
grant usage on schema public to authenticated, anon;
insert into auth.users (id) values ${USERS.map((id) => `('${id}')`).join(", ")};
create table organization_users (organization_id text not null, user_id uuid not null, role text not null, via text, disabled_at timestamptz);
create table customer_contacts (
  customer_id text not null, organization_id text not null, user_id uuid not null, role text not null,
  via text, expires_at timestamptz
);
insert into organization_users values
  ('T', '${OWNER}', 'owner', 'staff', null), ('B', '${OWNER}', 'owner', 'staff', null),
  ('T', '${STAFF}', 'member', 'staff', null), ('B', '${VIEWER}', 'viewer', 'staff', null),
  ('T', '${DISABLED}', 'member', 'staff', now()), ('T', '${MIXED}', 'member', 'staff', now());
insert into customer_contacts values
  ('C', 'B', '${STAFF}', 'contact', 'contact', null), ('A', 'T', '${MIXED}', 'contact', 'contact', null);
create table organization (id text primary key, disabled_at timestamptz);
insert into organization values ('T', null), ('B', now());
create table customer (id text primary key, status text);
insert into customer values ('A', 'active'), ('C', 'active');
create table profiles (id uuid primary key, disabled_at timestamptz);
insert into profiles select id, null from auth.users;
create table quote (id text primary key, organization_id text not null, customer_id text not null, status text not null);
create table invoice (id text primary key, organization_id text not null, customer_id text not null, status text not null);
create table asset (id text primary key, organization_id text not null, customer_id text not null);
`;

describe("suspended_in and disabled_in with suspension on the sources", () => {
  const db = new PGlite();

  beforeAll(async () => {
    await db.exec(SETUP);
    for (const part of await rlsAndHook(FIXTURE)) {
      await db.exec(part);
    }
  }, 120_000);

  afterAll(async () => {
    await db.close();
  });

  async function as<T>(
    role: string,
    claims: Claims,
    sql: string,
    values: unknown[] = [],
  ): Promise<T> {
    await db.exec("begin");
    try {
      await db.query("select set_config('request.jwt.claims', $1, true)", [
        JSON.stringify(claims),
      ]);
      await db.exec(`set local role ${role}`);
      const { rows } = await db.query<{ readonly value: T }>(sql, values);
      // SAFETY: each query selects one row with a `value` column of the type the caller names.
      return rows[0]?.value as T;
    } finally {
      await db.exec("rollback");
    }
  }

  async function mint(user: string): Promise<Claims> {
    const event = {
      user_id: user,
      claims: { sub: user, role: "authenticated", aal: "aal1" },
    };
    const result = await as<{ claims: Claims }>(
      "supabase_auth_admin",
      { role: "supabase_auth_admin" },
      "select permdock.custom_access_token_hook($1::jsonb) as value",
      [JSON.stringify(event)],
    );
    return result.claims;
  }

  function subjectOf(user: string, tenant?: string): Promise<unknown> {
    return as(
      "authenticated",
      { sub: user, role: "authenticated" },
      tenant === undefined
        ? "select permdock.permdock_subject() as value"
        : "select permdock.permdock_subject($1::text) as value",
      tenant === undefined ? [] : [tenant],
    );
  }

  it("lists the suspended tenant although every source filters it", async () => {
    const claims = await mint(OWNER);
    expect(claims["suspended_in"]).toStrictEqual(["B"]);
    expect(claims).not.toHaveProperty("disabled_in");
    expect(expandMemberships(claims["memberships"])).toStrictEqual([
      { scope: "organization", id: "T", roles: ["owner"], via: "staff" },
    ]);
    expect((await mint(STAFF))["suspended_in"]).toStrictEqual(["B"]);
    expect((await mint(VIEWER))["suspended_in"]).toStrictEqual(["B"]);
  });

  it("lists a tenant whose only membership row is disabled in disabled_in", async () => {
    const claims = await mint(DISABLED);
    expect(claims["disabled_in"]).toStrictEqual(["T"]);
    expect(claims).not.toHaveProperty("suspended_in");
    expect(expandMemberships(claims["memberships"])).toStrictEqual([]);
  });

  it("leaves a tenant out of disabled_in while another membership there is live", async () => {
    const claims = await mint(MIXED);
    expect(claims).not.toHaveProperty("disabled_in");
    expect(expandMemberships(claims["memberships"])).toHaveLength(1);
  });

  it("returns disabledIn from permdock_subject() for the tenant", async () => {
    expect(await subjectOf(DISABLED)).toMatchObject({ disabledIn: ["T"] });
    expect(await subjectOf(DISABLED, "T")).toMatchObject({
      disabledIn: ["T"],
      memberships: [],
    });
    expect(await subjectOf(DISABLED, "B")).toBeNull();
  });
});
