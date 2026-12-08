-- permdock generate: supabase.hook.defaultTenant names the first membership when no tenant is stored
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
  extra jsonb;
  ver bigint;
begin
  claims := claims - 'attrs' - 'custom_roles_ver' - 'datetime_preferences' - 'features';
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
      select used + octet_length(pdk_roles.held::text) + octet_length(pdk_tables.s::text) + octet_length(pdk_tables.r::text) + octet_length(pdk_tables.v::text) + 44 + octet_length(case jsonb_array_length(pdk_roles.held) when 0 then '' when 1 then (pdk_roles.held -> 0)::text else pdk_roles.held::text end) + coalesce(octet_length(to_jsonb(active)::text), 0) + 20 + octet_length(pdk_version.ver::text) as bytes from pdk_roles, pdk_version, pdk_tables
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
    claims := jsonb_set(claims, '{custom_roles_ver}', to_jsonb("permdock".custom_roles_version_for(active::uuid)));
  end if;
  extra := "public"."datetime_preference_claims"(uid);
  if extra is not null then
    claims := jsonb_set(claims, '{datetime_preferences}', extra);
  end if;
  extra := "public"."feature_claims"(uid);
  if extra is not null then
    claims := jsonb_set(claims, '{features}', extra);
  end if;
  claims := jsonb_set(claims, '{authz_ver}', to_jsonb(ver));
  return jsonb_set(event, '{claims}', claims);
end;
$$;
