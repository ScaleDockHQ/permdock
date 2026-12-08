-- permdock:hook v1 schema=permdock tenant=tenant_id budget=384 claims=user_role,roles,memberships,memberships_truncated,suspended_in,tenant_id,authz_ver
-- custom_access_token_hook(jsonb): memberships go active organization first and stop at the budget
-- supabase/config.toml:
--   [auth]
--   jwt_expiry = 900
--
--   [auth.hook.custom_access_token]
--   enabled = true
--   uri = "pg-functions://postgres/permdock/custom_access_token_hook"

create schema if not exists "permdock";
revoke all on schema "permdock" from public;

-- the global roles of p_user as a json array; no client role may execute it
create or replace function "permdock".global_roles_for(p_user uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_roles_user "public"."platform_roles"."user_id"%type := p_user;
  held jsonb;
begin
  select coalesce(jsonb_agg(distinct r."role"::text order by r."role"::text) filter (where r."role"::text is not null), '[]'::jsonb)
    into held
    from "public"."platform_roles" r
    where r."user_id" = v_roles_user;
  return held;
end;
$$;
revoke execute on function "permdock".global_roles_for(uuid) from public, anon, authenticated;

-- the membership entries the hook and subject_for read for p_user; no client role may execute it
create or replace function "permdock".memberships_for(p_user uuid)
returns table (ord integer, entry jsonb)
language plpgsql
stable
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
  v_user_0 "public"."memberships"."user_id"%type := p_user;
begin
  if not coalesce(p_user in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false) then
    return;
  end if;
  return query
  select x.ord, x.entry
  from (
    select 0 as ord,
      (case when s.scope = 'organization' then s.id else s.within ->> 'organization' end) as tenant,
      jsonb_strip_nulls(jsonb_build_object(
        'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
        'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
        'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
        'managed_by', s.managed_by, 'entitlements', s.seats
      )) as entry
    from (
      select m."scope"::text as scope, m."scope_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
      from "public"."memberships" m
      where m."user_id" = v_user_0
      group by m."scope"::text, m."scope_id"::text
      having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
    ) s
  ) x
  where (x.tenant is null or x.entry ? 'keep' or exists (select 1 from "public"."organizations" s where s."id"::text = x.tenant and s."disabled_at" is null));
end;
$$;
revoke execute on function "permdock".memberships_for(uuid) from public, anon, authenticated;

-- the membership entries of one tenant that subject_for(p_user, p_tenant) reads; no client role may execute it
create or replace function "permdock".memberships_for(p_user uuid, p_tenant text)
returns table (ord integer, entry jsonb)
language plpgsql
stable
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
  v_user_0 "public"."memberships"."user_id"%type := p_user;
begin
  if not coalesce(p_user in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false) then
    return;
  end if;
  return query
  select x.ord, x.entry
  from (
    select 0 as ord,
      (case when s.scope = 'organization' then s.id else s.within ->> 'organization' end) as tenant,
      jsonb_strip_nulls(jsonb_build_object(
        'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
        'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
        'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
        'managed_by', s.managed_by, 'entitlements', s.seats
      )) as entry
    from (
      select m."scope"::text as scope, m."scope_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
      from "public"."memberships" m
      where m."user_id" = v_user_0
      group by m."scope"::text, m."scope_id"::text
      having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
    ) s
  ) x
  where x.tenant = p_tenant
    and (x.tenant is null or x.entry ? 'keep' or exists (select 1 from "public"."organizations" s where s."id"::text = x.tenant and s."disabled_at" is null));
end;
$$;
revoke execute on function "permdock".memberships_for(uuid, text) from public, anon, authenticated;

-- the tenants p_user is a member of while the tenant is suspended, so a reader tells a suspension from a missing membership; no client role may execute it
create or replace function "permdock".suspended_in_for(p_user uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
  v_user_0 "public"."memberships"."user_id"%type := p_user;
  ids jsonb;
begin
  if not coalesce(p_user in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false) then
    return '[]'::jsonb;
  end if;
  select coalesce(jsonb_agg(t.tenant order by t.tenant), '[]'::jsonb) into ids
  from (
    select distinct x.tenant
    from (
      select 0 as ord,
        (case when s.scope = 'organization' then s.id else s.within ->> 'organization' end) as tenant,
        s.disabled as disabled,
        jsonb_strip_nulls(jsonb_build_object(
          'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
          'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
          'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
          'managed_by', s.managed_by, 'entitlements', s.seats
        )) as entry
      from (
        select m."scope"::text as scope, m."scope_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats, false as disabled
        from "public"."memberships" m
        where m."user_id" = v_user_0
        group by m."scope"::text, m."scope_id"::text
        having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
      ) s
    ) x
    where x.tenant is not null
      and not (x.entry ? 'keep')
      and not exists (select 1 from "public"."organizations" s where s."id"::text = x.tenant and s."disabled_at" is null)
    order by x.tenant
    limit 16
  ) t;
  return ids;
end;
$$;
revoke execute on function "permdock".suspended_in_for(uuid) from public, anon, authenticated;

create or replace function "permdock".custom_access_token_hook(event jsonb)
returns jsonb
language plpgsql
stable
set search_path = ''
as $$
declare
  claims jsonb := event -> 'claims';
  uid uuid := (event ->> 'user_id')::uuid;
  active text;
  held jsonb;
  kept jsonb := '[]'::jsonb;
  truncated boolean := false;
  in_active boolean := false;
  budget integer := 384;
  used integer := 0;
  suspended jsonb;
  ver bigint;
begin
  if not coalesce(uid in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false) then
    claims := claims - 'memberships_truncated' - 'attrs' - 'suspended_in' - 'tenant_id';
    claims := claims || jsonb_build_object('user_role', '[]'::jsonb, 'roles', '[]'::jsonb, 'memberships', '[]'::jsonb);
  select v.version into ver from "permdock"."permdock_authz_version" v where v.user_id = uid;
  claims := jsonb_set(claims, '{authz_ver}', to_jsonb(coalesce(ver, 0)));
    return jsonb_set(event, '{claims}', claims);
  end if;
  claims := claims - 'attrs';
  active := claims -> 'app_metadata' ->> 'tenant_id';
  -- supabase.hook.defaultTenant: with no stored active tenant, the one the token named, else the first membership
  if active is null then
    active := coalesce(
      event -> 'claims' ->> 'tenant_id',
      (select case when e.entry ->> 'scope' = 'organization' then e.entry ->> 'id' else e.entry -> 'within' ->> 'organization' end from "permdock".memberships_for(uid) e where case when e.entry ->> 'scope' = 'organization' then e.entry ->> 'id' else e.entry -> 'within' ->> 'organization' end is not null order by e.ord, 1 limit 1)
    );
  end if;
  -- one statement reads the roles, the memberships and the authorization version; the budget counts every slice
  with pdk_roles as (
      select "permdock".global_roles_for(uid) as held
    ),
    pdk_version as (
      select coalesce((select v.version from "permdock"."permdock_authz_version" v where v.user_id = uid), 0) as ver
    ),
    pdk_entries as (
      select e.ord, e.entry, case when e.entry ->> 'scope' = 'organization' then e.entry ->> 'id' else e.entry -> 'within' ->> 'organization' end as root_id
      from "permdock".memberships_for(uid) e
    ),
    pdk_plain as (
      select x.ord, x.entry, x.root_id,
        x.entry - 'scope' - 'id' - 'roles' - 'via' = '{}'::jsonb
          and jsonb_typeof(x.entry -> 'scope') = 'string'
          and coalesce(jsonb_typeof(x.entry -> 'via'), 'string') = 'string'
          and jsonb_typeof(x.entry -> 'id') = 'string'
          and jsonb_typeof(x.entry -> 'roles') = 'array'
          and not exists (select 1 from jsonb_array_elements(x.entry -> 'roles') v where jsonb_typeof(v) <> 'string') as plain
      from pdk_entries x
    ),
    pdk_tables as (
      select
        coalesce((select jsonb_agg(t.v order by t.v collate "C") from (select distinct p.entry ->> 'scope' as v from pdk_plain p where p.plain) t), '[]'::jsonb) as s,
        coalesce((select jsonb_agg(t.v order by t.v collate "C") from (select distinct r.v from pdk_plain p cross join lateral jsonb_array_elements_text(p.entry -> 'roles') as r(v) where p.plain) t), '[]'::jsonb) as r,
        coalesce((select jsonb_agg(t.v order by t.v collate "C") from (select distinct p.entry ->> 'via' as v from pdk_plain p where p.plain and p.entry ? 'via') t), '[]'::jsonb) as v
    ),
    pdk_items as (
      select p.ord, p.entry, p.root_id, p.plain,
        case when p.plain then
          jsonb_build_array(
            (select a.n - 1 from jsonb_array_elements_text(t.s) with ordinality as a(v, n) where a.v = p.entry ->> 'scope'),
            case when (p.entry ->> 'id') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then translate(rtrim(encode(decode(replace((p.entry ->> 'id'), '-', ''), 'hex'), 'base64'), '='), '+/', '-_') else '=' || (p.entry ->> 'id') end,
            coalesce((select a.n - 1 from jsonb_array_elements_text(t.v) with ordinality as a(v, n) where a.v = p.entry ->> 'via'), -1)
          ) || coalesce((
            select jsonb_agg(b.n - 1 order by q.o)
            from jsonb_array_elements_text(p.entry -> 'roles') with ordinality as q(v, o)
            join jsonb_array_elements_text(t.r) with ordinality as b(v, n) on b.v = q.v
          ), '[]'::jsonb)
        else p.entry end as item
      from pdk_plain p, pdk_tables t
    ),
    pdk_fixed as (
      select used + octet_length(pdk_roles.held::text) + octet_length(pdk_tables.s::text) + octet_length(pdk_tables.r::text) + octet_length(pdk_tables.v::text) + 44 + octet_length(case jsonb_array_length(pdk_roles.held) when 0 then '' when 1 then (pdk_roles.held -> 0)::text else pdk_roles.held::text end) + coalesce(octet_length(to_jsonb(active)::text), 0) + octet_length(pdk_version.ver::text) as bytes from pdk_roles, pdk_version, pdk_tables
    ),
    pdk_ranked as (
      select x.entry, x.item, x.plain, x.root_id is not distinct from active as current,
        row_number() over w as n,
        sum(octet_length(x.item::text)) over w as bytes
      from pdk_items x
      window w as (
        order by (x.root_id is not distinct from active) desc, x.ord, x.entry ->> 'scope', x.entry ->> 'id', x.entry::text
        rows between unbounded preceding and current row
      )
    ),
    pdk_kept as (
      select r.* from pdk_ranked r, pdk_fixed f where f.bytes + 2 + r.bytes + 2 * (r.n - 1) <= budget
    )
  select
    (select pdk_roles.held from pdk_roles),
    (select case when count(*) = 0 then '[]'::jsonb else jsonb_strip_nulls(jsonb_build_object(
        's', nullif((select t.s from pdk_tables t), '[]'::jsonb), 'r', nullif((select t.r from pdk_tables t), '[]'::jsonb), 'v', nullif((select t.v from pdk_tables t), '[]'::jsonb),
        'e', nullif(coalesce(jsonb_agg(k.item order by k.n) filter (where k.plain), '[]'::jsonb), '[]'::jsonb),
        'o', nullif(coalesce(jsonb_agg(k.item order by k.n) filter (where not k.plain), '[]'::jsonb), '[]'::jsonb)
      )) end from pdk_kept k),
    truncated or (select count(*) from pdk_ranked) > (select count(*) from pdk_kept),
    active is not null and coalesce((select bool_or(k.current) from pdk_ranked k), false),
    (select bytes from pdk_fixed),
    (select pdk_version.ver from pdk_version)
  into held, kept, truncated, in_active, used, ver;
  claims := jsonb_set(claims, '{roles}', held);
  if jsonb_array_length(held) = 1 then
    claims := jsonb_set(claims, '{user_role}', held -> 0);
  elsif jsonb_array_length(held) > 1 then
    claims := jsonb_set(claims, '{user_role}', held);
  end if;
  claims := jsonb_set(claims, '{memberships}', kept);
  -- outside the memberships budget: the tenants the user is a member of while the tenant is suspended; a token refresh that reuses its claims keeps the claim it holds
  claims := claims - 'suspended_in';
  suspended := "permdock".suspended_in_for(uid);
  if suspended <> '[]'::jsonb then
    claims := jsonb_set(claims, '{suspended_in}', suspended);
  end if;
  if truncated then
    claims := jsonb_set(claims, '{memberships_truncated}', 'true'::jsonb);
  else
    claims := claims - 'memberships_truncated';
  end if;
  if in_active then
    claims := jsonb_set(claims, '{tenant_id}', to_jsonb(active));
  end if;
  claims := jsonb_set(claims, '{authz_ver}', to_jsonb(ver));
  return jsonb_set(event, '{claims}', claims);
end;
$$;

-- the authorization version: bumped on every membership change, written to authz_ver
create table "permdock"."permdock_authz_version" (
  user_id uuid primary key references auth.users on delete cascade,
  version bigint not null default 0
);
alter table "permdock"."permdock_authz_version" enable row level security;
revoke all on table "permdock"."permdock_authz_version" from anon, authenticated, public;

-- bumps each listed user once, skipping users already deleted from auth.users; no client role may call it
create or replace function "permdock".permdock_bump_authz_version_for(p_users uuid[])
returns void
language sql
security definer
set search_path = ''
as $$
  insert into "permdock"."permdock_authz_version" as v (user_id, version)
  select distinct u, 1 from unnest(p_users) u
  where u is not null and exists (select 1 from auth.users au where au.id = u)
  on conflict (user_id) do update set version = v.version + 1;
  select set_config(
    'permdock.m.gen',
    (coalesce(nullif(current_setting('permdock.m.gen', true), ''), '0')::int + 1)::text,
    true
  )
$$;
revoke execute on function "permdock".permdock_bump_authz_version_for(uuid[]) from public, anon, authenticated;

-- one bump per statement: the users in the transition tables, old and new, each once
create or replace function "permdock".permdock_bump_authz_version()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  column_name text := tg_argv[0];
  users uuid[] := '{}';
  holder uuid[];
begin
  if tg_op <> 'INSERT' then
    execute format('select coalesce(array_agg(distinct %1$I::text::uuid), ''{}'') from permdock_old where %1$I is not null', column_name)
      into holder;
    users := users || holder;
  end if;
  if tg_op <> 'DELETE' then
    execute format('select coalesce(array_agg(distinct %1$I::text::uuid), ''{}'') from permdock_new where %1$I is not null', column_name)
      into holder;
    users := users || holder;
  end if;
  perform "permdock".permdock_bump_authz_version_for(users);
  return null;
end;
$$;
revoke execute on function "permdock".permdock_bump_authz_version() from public, anon, authenticated;
create or replace trigger "permdock_authz_version_insert"
  after insert on "public"."memberships"
  referencing new table as permdock_new
  for each statement execute function "permdock".permdock_bump_authz_version('user_id');
create or replace trigger "permdock_authz_version_update"
  after update on "public"."memberships"
  referencing old table as permdock_old new table as permdock_new
  for each statement execute function "permdock".permdock_bump_authz_version('user_id');
create or replace trigger "permdock_authz_version_delete"
  after delete on "public"."memberships"
  referencing old table as permdock_old
  for each statement execute function "permdock".permdock_bump_authz_version('user_id');
create or replace trigger "permdock_authz_version_insert"
  after insert on "public"."platform_roles"
  referencing new table as permdock_new
  for each statement execute function "permdock".permdock_bump_authz_version('user_id');
create or replace trigger "permdock_authz_version_update"
  after update on "public"."platform_roles"
  referencing old table as permdock_old new table as permdock_new
  for each statement execute function "permdock".permdock_bump_authz_version('user_id');
create or replace trigger "permdock_authz_version_delete"
  after delete on "public"."platform_roles"
  referencing old table as permdock_old
  for each statement execute function "permdock".permdock_bump_authz_version('user_id');

-- sends every version bump on the server topic and on the user's authz:<uid>
create or replace function "permdock".permdock_broadcast_authz_version()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  r record;
begin
  if to_regprocedure('realtime.send(jsonb, text, text, boolean)') is not null then
    for r in select * from permdock_new loop
      perform realtime.send(jsonb_build_object('user_id', r.user_id, 'version', r.version), 'changed', 'better_supabase:authz', true);
      perform realtime.send(jsonb_build_object('user_id', r.user_id, 'version', r.version), 'changed', 'authz:' || r.user_id::text, true);
    end loop;
  end if;
  return null;
end;
$$;
revoke execute on function "permdock".permdock_broadcast_authz_version() from public, anon, authenticated;
create or replace trigger permdock_authz_version_broadcast_insert
  after insert on "permdock"."permdock_authz_version"
  referencing new table as permdock_new
  for each statement execute function "permdock".permdock_broadcast_authz_version();
create or replace trigger permdock_authz_version_broadcast_update
  after update on "permdock"."permdock_authz_version"
  referencing new table as permdock_new
  for each statement execute function "permdock".permdock_broadcast_authz_version();

-- the subject the hook would mint for p_user, for a backend acting for a stored user; no client role may execute it
create or replace function "permdock".subject_for(p_user uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  uid uuid := p_user;
  held jsonb;
  memberships jsonb;
  custom jsonb := '[]'::jsonb;
  ver bigint;
  suspended jsonb := '[]'::jsonb;
  claims jsonb := '{}'::jsonb;
begin
  if uid is null or not exists (select 1 from auth.users u where u.id = uid) then
    return null;
  end if;
  if not coalesce(uid in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false) then
    return jsonb_build_object('id', uid::text, 'active', false);
  end if;
  held := "permdock".global_roles_for(uid);
  select coalesce(jsonb_agg(x.entry order by x.ord, x.entry ->> 'scope', x.entry ->> 'id', x.entry::text), '[]'::jsonb)
    into memberships
    from "permdock".memberships_for(uid) x;
  suspended := "permdock".suspended_in_for(uid);
  select v.version into ver from "permdock"."permdock_authz_version" v where v.user_id = uid;
  ver := coalesce(ver, 0);
  return jsonb_strip_nulls(jsonb_build_object(
    'claims', case when claims = '{}'::jsonb then null else claims end,
    'id', uid::text,
    'active', true,
    'roles', held,
    'memberships', memberships,
    'suspendedIn', case when suspended = '[]'::jsonb then null else suspended end,
    'customRoles', custom,
    'authzVersion', ver
  ));
end;
$$;
revoke execute on function "permdock".subject_for(uuid) from public, anon, authenticated;

-- the subject the hook would mint for p_user, with the memberships of p_tenant only, for a backend acting for a stored user; no client role may execute it
create or replace function "permdock".subject_for(p_user uuid, p_tenant text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  uid uuid := p_user;
  held jsonb;
  memberships jsonb;
  custom jsonb := '[]'::jsonb;
  ver bigint;
  suspended jsonb := '[]'::jsonb;
  claims jsonb := '{}'::jsonb;
begin
  if uid is null or not exists (select 1 from auth.users u where u.id = uid) then
    return null;
  end if;
  if not coalesce(uid in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false) then
    return jsonb_build_object('id', uid::text, 'active', false);
  end if;
  held := "permdock".global_roles_for(uid);
  select coalesce(jsonb_agg(x.entry order by x.ord, x.entry ->> 'scope', x.entry ->> 'id', x.entry::text), '[]'::jsonb)
    into memberships
    from "permdock".memberships_for(uid, p_tenant::text) x;
  select case when ids ? p_tenant::text then jsonb_build_array(p_tenant::text) else '[]'::jsonb end
    into suspended
    from (select "permdock".suspended_in_for(uid) as ids) s;
  select v.version into ver from "permdock"."permdock_authz_version" v where v.user_id = uid;
  ver := coalesce(ver, 0);
  return jsonb_strip_nulls(jsonb_build_object(
    'claims', case when claims = '{}'::jsonb then null else claims end,
    'id', uid::text,
    'active', true,
    'roles', held,
    'memberships', memberships,
    'suspendedIn', case when suspended = '[]'::jsonb then null else suspended end,
    'customRoles', custom,
    'authzVersion', ver
  ));
end;
$$;
revoke execute on function "permdock".subject_for(uuid, text) from public, anon, authenticated;

-- the signed-in user's subject_for record, for a bootstrap that seeds the authorizer; null when anonymous or suspended
create or replace function "permdock".permdock_subject()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  subject jsonb := "permdock".subject_for((select "permdock".permdock_user_id()));
begin
  if subject is null or (subject ->> 'active') is distinct from 'true' then
    return null;
  end if;
  return subject;
end;
$$;
revoke execute on function "permdock".permdock_subject() from public, anon, authenticated;
grant execute on function "permdock".permdock_subject() to authenticated;

-- the signed-in user's subject_for record for one tenant, better-supabase's subjectForTenant; null for a null, malformed or unknown tenant and for a tenant the caller is no member of
create or replace function "permdock".permdock_subject(p_tenant text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_tenant text;
  subject jsonb;
begin
  if p_tenant is null then
    return null;
  end if;
  begin
    v_tenant := p_tenant::text;
  exception when invalid_text_representation then
    return null;
  end;
  subject := "permdock".subject_for((select "permdock".permdock_user_id()), v_tenant);
  if subject is null
    or (subject ->> 'active') is distinct from 'true'
    or (coalesce(jsonb_array_length(subject -> 'memberships'), 0) = 0 and subject -> 'suspendedIn' is null) then
    return null;
  end if;
  return subject || jsonb_build_object('tenant', v_tenant::text);
end;
$$;
revoke execute on function "permdock".permdock_subject(text) from public, anon, authenticated;
grant execute on function "permdock".permdock_subject(text) to authenticated;

-- the authorization version subject_for reports for p_user, for a cheap freshness check; no client role may execute it
create or replace function "permdock".authz_version_for(p_user uuid)
returns bigint
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  uid uuid := p_user;
  ver bigint;
begin
  if uid is null or not exists (select 1 from auth.users u where u.id = uid) then
    return null;
  end if;
  if not coalesce(uid in (select s."id" from "public"."profiles" s where s."disabled_at" is null), false) then
    return null;
  end if;
  select v.version into ver from "permdock"."permdock_authz_version" v where v.user_id = uid;
  ver := coalesce(ver, 0);
  return ver;
end;
$$;
revoke execute on function "permdock".authz_version_for(uuid) from public, anon, authenticated;

-- the live memberships of one scope instance, for a backend that lists members over PostgREST; no client role may execute it
create or replace function "permdock".members_of(p_scope text, p_id text)
returns jsonb
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(jsonb_agg(jsonb_build_object(
      'principal', jsonb_build_object('id', s.user_id),
      'membership', jsonb_strip_nulls(jsonb_build_object(
        'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
        'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
        'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
        'managed_by', s.managed_by, 'entitlements', s.seats
      ))
    ) order by s.user_id, s.roles::text), '[]'::jsonb)
  from (
      select m."user_id"::text as user_id, m."scope"::text as scope, m."scope_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
      from "public"."memberships" m
      where m."scope"::text = $1::text and m."scope_id"::text = $2::text
      group by m."user_id", m."scope"::text, m."scope_id"::text
      having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) s
$$;
revoke execute on function "permdock".members_of(text, text) from public, anon, authenticated;

-- supabase_auth_admin: the grants and read policies the hook needs
grant usage on schema "permdock" to supabase_auth_admin;
grant execute on function "permdock".custom_access_token_hook(jsonb) to supabase_auth_admin;
revoke execute on function "permdock".custom_access_token_hook(jsonb) from authenticated, anon, public;
grant execute on function "permdock".memberships_for(uuid) to supabase_auth_admin;
grant execute on function "permdock".global_roles_for(uuid) to supabase_auth_admin;
grant execute on function "permdock".suspended_in_for(uuid) to supabase_auth_admin;
grant usage on schema "public" to supabase_auth_admin;
grant select on table "public"."profiles" to supabase_auth_admin;
create policy "permdock_auth_admin_read_status_users" on "public"."profiles"
  as permissive for select
  to supabase_auth_admin
  using (true);
grant select on table "permdock"."permdock_authz_version" to supabase_auth_admin;
create policy "permdock_auth_admin_read_version" on "permdock"."permdock_authz_version"
  as permissive for select
  to supabase_auth_admin
  using (true);
