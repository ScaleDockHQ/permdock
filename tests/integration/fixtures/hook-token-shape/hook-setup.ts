import type { Postgres } from "../../src/support/postgres.ts";

/**
 * The database and token fixture of the hook token tests and the hook mint
 * bench.
 */
export const OWNER = "00000000-0000-4000-8000-0000000000d1";
export const CONTACT = "00000000-0000-4000-8000-0000000000d2";
export const SUSPENDED = "00000000-0000-4000-8000-0000000000d3";
export const USERS = [OWNER, CONTACT, SUSPENDED];

export const SETUP = `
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
insert into auth.users (id) values ${USERS.map((id) => `('${id}')`).join(", ")};
create table memberships (
  user_id uuid not null, scope text not null, scope_id text not null, role text,
  via text, expires_at timestamptz, managed_by text, seats text[]
);
insert into memberships values
  ('${OWNER}', 'organization', 'T', 'owner', 'staff', null, null, null),
  ('${OWNER}', 'organization', 'B', 'mechanic', 'staff', null, null, null),
  ('${OWNER}', 'organization', 'X', 'owner', 'staff', null, null, null),
  ('${OWNER}', 'organization', 'N', null, 'staff', null, null, null),
  ('${SUSPENDED}', 'organization', 'T', 'admin', 'staff', null, null, null);
create table customer_contacts (customer_id text not null, organization_id text not null, user_id uuid not null);
insert into customer_contacts values ('A', 'T', '${CONTACT}');
create table profiles (id uuid primary key, disabled_at timestamptz);
insert into profiles select id, null from auth.users;
update profiles set disabled_at = now() where id = '${SUSPENDED}';
create table organization (id text primary key, disabled_at timestamptz);
insert into organization values ('T', null), ('B', null), ('X', now());
`;

export type Claims = Record<string, unknown>;

/** The claims Supabase Auth puts in a token before the hook runs. */
export function baseClaims(active: string | null): Claims {
  return {
    aud: "authenticated",
    exp: 1_900_000_000,
    iat: 1_899_996_400,
    iss: "https://abcdefghijklmnopqrst.supabase.co/auth/v1",
    sub: OWNER,
    email: "someone.with.a.long.address@example-company.com",
    phone: "",
    app_metadata: {
      provider: "email",
      providers: ["email"],
      ...(active === null ? {} : { active_organization: active }),
    },
    user_metadata: {},
    role: "authenticated",
    aal: "aal1",
    amr: [{ method: "password", timestamp: 1_899_996_400 }],
    session_id: "11111111-2222-4333-8444-555555555555",
    is_anonymous: false,
  };
}

/** The claims the hook mints for the owner, with `active` as the active tenant. */
export async function mint(
  db: Postgres,
  active: string | null,
): Promise<Claims> {
  const result = await db.admin.query<{ event: { claims: Claims } }>(
    "select permdock.custom_access_token_hook($1::jsonb) as event",
    [JSON.stringify({ user_id: OWNER, claims: baseClaims(active) })],
  );
  return result.rows[0]?.event.claims ?? {};
}

/** Gives the owner `organizations` memberships with `roles` roles each. */
export async function seed(
  db: Postgres,
  organizations: number,
  roles: number,
): Promise<void> {
  const admin = db.admin;
  await admin.query("set session_replication_role = replica");
  await admin.query(`delete from memberships where user_id = '${OWNER}'`);
  await admin.query(
    `delete from permdock.user_roles where user_id = '${OWNER}'`,
  );
  await admin.query(
    `insert into memberships
       select '${OWNER}', 'organization', 'org-' || lpad(o::text, 4, '0'), 'role-' || r, 'staff', null, null, null
       from generate_series(1, ${String(organizations)}) o, generate_series(1, ${String(roles)}) r`,
  );
  await admin.query(
    `insert into organization select 'org-' || lpad(o::text, 4, '0'), null from generate_series(1, ${String(organizations)}) o on conflict do nothing`,
  );
  await admin.query(
    `insert into permdock.user_roles values ('${OWNER}', 'platform-support')`,
  );
  await admin.query("set session_replication_role = origin");
}
