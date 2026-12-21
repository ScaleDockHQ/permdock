-- better-supabase module: memberships
-- @bsb-block memberships@3 managed
-- @bsb-hash sha256:6e29e977143874caed19510748a77a59728991ab8aa77c171587c0df620a3844
-- Memberships with roles, member_organization_ids() and has_organization_role() for RLS policies, and membership_claims() for the access token hook. Adopt an existing memberships table through blocks.memberships.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

grant usage on schema better_supabase to supabase_auth_admin;

set check_function_bodies = off;

-- public.organization_memberships is the app's table, and it has every column this block needs.
-- public.organization_memberships already has an index on (user_id), so this block adds none.

alter table "public"."organization_memberships"
  enable row level security;

-- The top-level `tenant_id` claim (custom access token hook) or
-- `app_metadata.tenant_id` (switch_organization), while the caller is
-- still a member: a token issued before a removal grants nothing. Never
-- user_metadata: users can write it.
create or replace function better_supabase.current_tenant_id()
  returns uuid
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select (select m."organization_id"::text from "public"."organization_memberships" m where m."organization_id"::text = nullif(coalesce(auth.jwt() ->> 'tenant_id', auth.jwt() -> 'app_metadata' ->> 'tenant_id'), '') and m."user_id" = auth.uid() limit 1)::uuid
$$;

revoke execute on function better_supabase.current_tenant_id() from public;

grant execute
  on function better_supabase.current_tenant_id()
  to anon, authenticated, service_role, supabase_auth_admin;

create or replace function better_supabase.clear_tenant_claim()
  returns trigger
  language plpgsql
  security definer
  set search_path = ''
  as $$
begin
  update auth.users u
  set raw_app_meta_data = u.raw_app_meta_data - 'tenant_id'
  where u.id = old."user_id"
    and u.raw_app_meta_data ->> 'tenant_id' = old."organization_id"::text;
  return null;
end;
$$;

revoke execute on function better_supabase.clear_tenant_claim() from public, anon, authenticated;

create trigger "bsb_clear_tenant_claim"
  after delete on "public"."organization_memberships"
  for each row
  execute function better_supabase.clear_tenant_claim();

-- Policies compare against the set once per statement:
--   using (organization_id in (select better_supabase.member_organization_ids('{owner,admin}')))
-- has_organization_role(organization) answers for one organization, in functions and checks.
-- Prefer the access contract (better_supabase.can, tenant_ids_with) for
-- permission checks; these answer by role name.
-- Under the authorization provider, membership comes from its memberIds;
-- the memberships table only names roles.
create or replace function better_supabase.member_organization_ids (
  roles text[] default null
)
  returns setof uuid
  language sql
  rows 1
  stable
  security definer
  set search_path = ''
  as $$
  select p.id
  from permdock.member_organization_ids() as p(id)
  where member_organization_ids.roles is null
    and not better_supabase.user_disabled((select auth.uid()))
    and not better_supabase.tenant_disabled(p.id)
    and (
    coalesce((select auth.jwt() -> 'act' ->> 'kind'), '') is distinct from 'support'
    or (select better_supabase.support_session_live())
  ) and p.id::text = coalesce((select better_supabase.support_tenant_id()), p.id::text)
  union
  select m."organization_id"
  from "public"."organization_memberships" m
  where member_organization_ids.roles is not null
    and m."user_id" = (select auth.uid())
    and m."role" = any (member_organization_ids.roles)
    and not better_supabase.user_disabled(m."user_id")
    and not better_supabase.tenant_disabled(m."organization_id")
    and (
    coalesce((select auth.jwt() -> 'act' ->> 'kind'), '') is distinct from 'support'
    or (select better_supabase.support_session_live())
  ) and m."organization_id"::text = coalesce((select better_supabase.support_tenant_id()), m."organization_id"::text)
    and m."organization_id" in (select p.id from permdock.member_organization_ids() as p(id))
$$;

create or replace function better_supabase.has_organization_role (
  organization uuid,
  roles        text[] default null
)
  returns boolean
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select has_organization_role.organization in (
    select better_supabase.member_organization_ids(has_organization_role.roles)
  )
$$;

-- The role of a user in a tenant, or null when they aren't a member.
create or replace function better_supabase.organization_member_role (
  organization uuid,
  member       uuid
)
  returns text
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select m."role" from "public"."organization_memberships" m where m."organization_id" = organization_member_role.organization and m."user_id" = organization_member_role.member and m."organization_id" in (select p.id from permdock.member_organization_ids_for(organization_member_role.member) as p(id))
$$;

-- The roles of a user in a tenant, highest-ranked first, or null when they
-- aren't a member.
create or replace function better_supabase.organization_member_roles (
  organization uuid,
  member       uuid
)
  returns text[]
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select array[m."role"]::text[]
  from "public"."organization_memberships" m where m."organization_id" = organization_member_roles.organization and m."user_id" = organization_member_roles.member and m."organization_id" in (select p.id from permdock.member_organization_ids_for(organization_member_roles.member) as p(id))
$$;

revoke execute
  on function better_supabase.organization_member_roles(uuid, uuid)
  from public, anon, authenticated;

grant execute on function better_supabase.organization_member_roles(uuid, uuid) to service_role;

-- public.organization_memberships: the app's policy organization_memberships_read already allows what bsb_memberships_read would, so the block adds none.

revoke execute on function better_supabase.member_organization_ids(text[]) from public;

revoke execute on function better_supabase.has_organization_role(uuid, text[]) from public;

revoke execute
  on function better_supabase.organization_member_role(uuid, uuid)
  from public, anon, authenticated;

grant execute
  on function better_supabase.member_organization_ids(text[])
  to anon, authenticated, service_role;

grant execute
  on function better_supabase.has_organization_role(uuid, text[])
  to anon, authenticated, service_role;

grant execute on function better_supabase.organization_member_role(uuid, uuid) to service_role;

-- The memberships claim. `claimFormat: 'array'` (the default) is
-- [{ scope, id, roles }]; `'map'` is { [tenant id]: role }; `'summary'`
-- is { form, roles, tenants } with a role index per tenant, or a sorted
-- array of indexes when a member holds several roles. When an
-- authorization provider's hook writes this claim, use its hook instead.
-- Otherwise call it from your custom access token hook:
--   return jsonb_set(event, '{claims,memberships}',
--     better_supabase.membership_claims((event ->> 'user_id')::uuid));
-- Disabled users and tenants (blocks.permissions.disabled) are left out.
-- The claim holds the 50 oldest memberships (claimLimit), so a token
-- stays small; membership_claims_truncated says when more exist, for a
-- memberships_truncated claim that sends the app to the database instead:
--   event := jsonb_set(event, '{claims,memberships_truncated}',
--     to_jsonb(better_supabase.membership_claims_truncated((event ->> 'user_id')::uuid)));
create or replace function better_supabase.membership_claims (
  user_id uuid
)
  returns jsonb
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select coalesce(jsonb_agg(jsonb_build_object(
      'scope', 'tenant',
      'id', m."organization_id",
      'roles', jsonb_build_array(m."role")
    ) order by m."created_at", m."organization_id"), '[]'::jsonb)
  from (
    select m.*
    from "public"."organization_memberships" m
    where m."user_id" = membership_claims.user_id
      and not better_supabase.user_disabled(membership_claims.user_id)
      and not better_supabase.tenant_disabled(m."organization_id")
    order by m."created_at", m."organization_id"
    limit 50
  ) m
$$;

revoke execute on function better_supabase.membership_claims(uuid) from public, anon, authenticated;

grant execute
  on function better_supabase.membership_claims(uuid)
  to service_role, supabase_auth_admin;

-- Whether the user has more memberships than membership_claims holds.
create or replace function better_supabase.membership_claims_truncated (
  user_id uuid
)
  returns boolean
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select count(*) > 50
  from (
    select 1
    from "public"."organization_memberships" m
    where m."user_id" = membership_claims_truncated.user_id
      and not better_supabase.user_disabled(membership_claims_truncated.user_id)
      and not better_supabase.tenant_disabled(m."organization_id")
    limit 51
  ) x
$$;

revoke execute
  on function better_supabase.membership_claims_truncated(uuid)
  from public, anon, authenticated;

grant execute
  on function better_supabase.membership_claims_truncated(uuid)
  to service_role, supabase_auth_admin;

reset check_function_bodies;

-- Tenant isolation (ADR 0099): permissive policies combine with or, so one
-- the app adds would widen the block's. These restrictive policies keep each
-- table to the caller's organizations and what the block's policies grant.
create policy bsb_tenant_scope_select on "public"."organization_memberships"
  as restrictive
  for select
  to public
  using (
    "organization_id" = any(array(select better_supabase.member_organization_ids()))
    or
      ("user_id" = (select auth.uid()) or "organization_id" = any(array(select
      better_supabase.member_organization_ids())))
  );

create policy bsb_tenant_scope_insert on "public"."organization_memberships"
  as restrictive
  for insert
  to public
  with check ("organization_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_update on "public"."organization_memberships"
  as restrictive
  for update
  to public
  using ("organization_id" = any(array(select better_supabase.member_organization_ids())))
  with check ("organization_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_delete on "public"."organization_memberships"
  as restrictive
  for delete
  to public
  using ("organization_id" = any(array(select better_supabase.member_organization_ids())));
