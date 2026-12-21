SET local check_function_bodies = off;

CREATE OR REPLACE FUNCTION permdock.permitted_customer_ids_by_permission (
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."contacts"."user_id"%type := (select "permdock".permdock_user_id());
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer') g(grant_key)
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer', 'deny') g(grant_key)
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select ids.id, ids.grant_key
  from (
  select (ms.id)::uuid, rp.grant_key
  from (
    select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('contact') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."contacts" m
    where m."user_id" = v_user_0
    group by m."customer_id", m."organization_id"
    having jsonb_build_array('contact') is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = r.role and rpk.scope = 'customer' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and ms.scope = 'customer'
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or ms.within ->> 'organization' = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and (nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', '') is null or (ms.within ->> 'organization')::text = nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', ''))
    and coalesce((ms.within ->> 'organization')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (ms.id)::uuid, ck.grant_key
  from (
    select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('contact') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."contacts" m
    where m."user_id" = v_user_0
    group by m."customer_id", m."organization_id"
    having jsonb_build_array('contact') is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select k.grant_key
      from (select pdk_c.grant_keys as keys
        from (
          select 0 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id is null and c.scope = 'customer' and c.scope_id is null and c.role = r.role
          union all
          select 1 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id = (ms.within ->> 'organization')::uuid and c.scope = 'customer' and (c.scope_id is null or c.scope_id = (ms.id)::text) and c.role = r.role
        ) pdk_c
        order by pdk_c.pri, pdk_c.scope_id nulls last
        limit 1) pdk_e
      cross join lateral unnest(pdk_e.keys) k(grant_key)
      where k.grant_key = any((select pdk_f.keys from pdk_f)::text[])) ck(grant_key)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and ms.scope = 'customer'
    and not (r.role = any(array['admin', 'contact', 'guest', 'lead', 'member', 'owner']::text[]))
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or ms.within ->> 'organization' = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and (nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', '') is null or (ms.within ->> 'organization')::text = nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', ''))
    and coalesce((ms.within ->> 'organization')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  ) ids(id, grant_key)
  where ((select ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))) or ("permdock".permdock_api_key_allows(ids.grant_key)))
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_customer_ids_by_permission (
  p_permission  text,
  p_conditioned boolean
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."contacts"."user_id"%type := (select "permdock".permdock_user_id());
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer', 'conditioned-allow') g(grant_key)
    where p_conditioned
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer', 'conditioned-deny') g(grant_key)
    where p_conditioned
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select ids.id, ids.grant_key
  from (
  select (ms.id)::uuid, rp.grant_key
  from (
    select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('contact') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."contacts" m
    where m."user_id" = v_user_0
    group by m."customer_id", m."organization_id"
    having jsonb_build_array('contact') is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = r.role and rpk.scope = 'customer' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and ms.scope = 'customer'
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or ms.within ->> 'organization' = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and (nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', '') is null or (ms.within ->> 'organization')::text = nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', ''))
    and coalesce((ms.within ->> 'organization')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (ms.id)::uuid, ck.grant_key
  from (
    select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('contact') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."contacts" m
    where m."user_id" = v_user_0
    group by m."customer_id", m."organization_id"
    having jsonb_build_array('contact') is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select k.grant_key
      from (select pdk_c.grant_keys as keys
        from (
          select 0 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id is null and c.scope = 'customer' and c.scope_id is null and c.role = r.role
          union all
          select 1 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id = (ms.within ->> 'organization')::uuid and c.scope = 'customer' and (c.scope_id is null or c.scope_id = (ms.id)::text) and c.role = r.role
        ) pdk_c
        order by pdk_c.pri, pdk_c.scope_id nulls last
        limit 1) pdk_e
      cross join lateral unnest(pdk_e.keys) k(grant_key)
      where k.grant_key = any((select pdk_f.keys from pdk_f)::text[])) ck(grant_key)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and ms.scope = 'customer'
    and not (r.role = any(array['admin', 'contact', 'guest', 'lead', 'member', 'owner']::text[]))
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or ms.within ->> 'organization' = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and (nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', '') is null or (ms.within ->> 'organization')::text = nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', ''))
    and coalesce((ms.within ->> 'organization')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  ) ids(id, grant_key)
  where ((select ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))) or ("permdock".permdock_api_key_allows(ids.grant_key)))
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_customer_ids_by_permission_for (
  p_user       uuid,
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."contacts"."user_id"%type := p_user;
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer') g(grant_key)
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer', 'deny') g(grant_key)
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select (ms.id)::uuid, rp.grant_key
  from (
    select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('contact') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."contacts" m
    where m."user_id" = v_user_0
    group by m."customer_id", m."organization_id"
    having jsonb_build_array('contact') is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = r.role and rpk.scope = 'customer' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where coalesce(p_user::text, '') <> ''
    and ms.scope = 'customer'
    and coalesce((ms.within ->> 'organization')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (ms.id)::uuid, ck.grant_key
  from (
    select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('contact') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."contacts" m
    where m."user_id" = v_user_0
    group by m."customer_id", m."organization_id"
    having jsonb_build_array('contact') is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select k.grant_key
      from (select pdk_c.grant_keys as keys
        from (
          select 0 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id is null and c.scope = 'customer' and c.scope_id is null and c.role = r.role
          union all
          select 1 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id = (ms.within ->> 'organization')::uuid and c.scope = 'customer' and (c.scope_id is null or c.scope_id = (ms.id)::text) and c.role = r.role
        ) pdk_c
        order by pdk_c.pri, pdk_c.scope_id nulls last
        limit 1) pdk_e
      cross join lateral unnest(pdk_e.keys) k(grant_key)
      where k.grant_key = any((select pdk_f.keys from pdk_f)::text[])) ck(grant_key)
  where coalesce(p_user::text, '') <> ''
    and ms.scope = 'customer'
    and not (r.role = any(array['admin', 'contact', 'guest', 'lead', 'member', 'owner']::text[]))
    and coalesce((ms.within ->> 'organization')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_customer_ids_by_permission_for (
  p_user        uuid,
  p_permission  text,
  p_conditioned boolean
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."contacts"."user_id"%type := p_user;
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer', 'conditioned-allow') g(grant_key)
    where p_conditioned
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'customer', 'conditioned-deny') g(grant_key)
    where p_conditioned
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select (ms.id)::uuid, rp.grant_key
  from (
    select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('contact') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."contacts" m
    where m."user_id" = v_user_0
    group by m."customer_id", m."organization_id"
    having jsonb_build_array('contact') is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = r.role and rpk.scope = 'customer' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where coalesce(p_user::text, '') <> ''
    and ms.scope = 'customer'
    and coalesce((ms.within ->> 'organization')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (ms.id)::uuid, ck.grant_key
  from (
    select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('contact') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."contacts" m
    where m."user_id" = v_user_0
    group by m."customer_id", m."organization_id"
    having jsonb_build_array('contact') is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select k.grant_key
      from (select pdk_c.grant_keys as keys
        from (
          select 0 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id is null and c.scope = 'customer' and c.scope_id is null and c.role = r.role
          union all
          select 1 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id = (ms.within ->> 'organization')::uuid and c.scope = 'customer' and (c.scope_id is null or c.scope_id = (ms.id)::text) and c.role = r.role
        ) pdk_c
        order by pdk_c.pri, pdk_c.scope_id nulls last
        limit 1) pdk_e
      cross join lateral unnest(pdk_e.keys) k(grant_key)
      where k.grant_key = any((select pdk_f.keys from pdk_f)::text[])) ck(grant_key)
  where coalesce(p_user::text, '') <> ''
    and ms.scope = 'customer'
    and not (r.role = any(array['admin', 'contact', 'guest', 'lead', 'member', 'owner']::text[]))
    and coalesce((ms.within ->> 'organization')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_by_permission (
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."organization_memberships"."user_id"%type := (select "permdock".permdock_user_id());
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key)
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key)
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select ids.id, ids.grant_key
  from (
  select (ms.id)::uuid, rp.grant_key
  from (
    select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."organization_memberships" m
    where m."user_id" = v_user_0
    group by m."organization_id"
    having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = r.role and rpk.scope = 'organization' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and ms.scope = 'organization'
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or ms.id = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and (nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', '') is null or (ms.id)::text = nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', ''))
    and coalesce((ms.id)::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (ms.id)::uuid, ck.grant_key
  from (
    select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."organization_memberships" m
    where m."user_id" = v_user_0
    group by m."organization_id"
    having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select k.grant_key
      from (select pdk_c.grant_keys as keys
        from (
          select 0 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id is null and c.scope = 'organization' and c.scope_id is null and c.role = r.role
          union all
          select 1 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id = (ms.id)::uuid and c.scope = 'organization' and (c.scope_id is null or c.scope_id = (ms.id)::text) and c.role = r.role
        ) pdk_c
        order by pdk_c.pri, pdk_c.scope_id nulls last
        limit 1) pdk_e
      cross join lateral unnest(pdk_e.keys) k(grant_key)
      where k.grant_key = any((select pdk_f.keys from pdk_f)::text[])) ck(grant_key)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and ms.scope = 'organization'
    and not (r.role = any(array['admin', 'contact', 'guest', 'lead', 'member', 'owner']::text[]))
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or ms.id = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and (nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', '') is null or (ms.id)::text = nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', ''))
    and coalesce((ms.id)::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (k ->> 'tenant')::uuid, rp.grant_key
  from (select ((select auth.jwt()) -> 'api_key') as k) api_key
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(k -> 'roles') when 'array' then k -> 'roles' else '[]'::jsonb end
  ) r(role)
  join "permdock".role_permissions rp on rp.role = r.role
  where jsonb_typeof(k) = 'object'
    and coalesce((select "permdock".permdock_user_id())::text, '') = ''
    and coalesce(k ->> 'tenant', '') <> ''
    and coalesce((k ->> 'tenant')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
    and rp.scope = 'organization'
  ) ids(id, grant_key)
  where ((select ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))) or ("permdock".permdock_api_key_allows(ids.grant_key)))
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_by_permission (
  p_permission  text,
  p_conditioned boolean
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."organization_memberships"."user_id"%type := (select "permdock".permdock_user_id());
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'conditioned-allow') g(grant_key)
    where p_conditioned
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'conditioned-deny') g(grant_key)
    where p_conditioned
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select ids.id, ids.grant_key
  from (
  select (ms.id)::uuid, rp.grant_key
  from (
    select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."organization_memberships" m
    where m."user_id" = v_user_0
    group by m."organization_id"
    having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = r.role and rpk.scope = 'organization' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and ms.scope = 'organization'
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or ms.id = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and (nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', '') is null or (ms.id)::text = nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', ''))
    and coalesce((ms.id)::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (ms.id)::uuid, ck.grant_key
  from (
    select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."organization_memberships" m
    where m."user_id" = v_user_0
    group by m."organization_id"
    having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select k.grant_key
      from (select pdk_c.grant_keys as keys
        from (
          select 0 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id is null and c.scope = 'organization' and c.scope_id is null and c.role = r.role
          union all
          select 1 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id = (ms.id)::uuid and c.scope = 'organization' and (c.scope_id is null or c.scope_id = (ms.id)::text) and c.role = r.role
        ) pdk_c
        order by pdk_c.pri, pdk_c.scope_id nulls last
        limit 1) pdk_e
      cross join lateral unnest(pdk_e.keys) k(grant_key)
      where k.grant_key = any((select pdk_f.keys from pdk_f)::text[])) ck(grant_key)
  where coalesce((select "permdock".permdock_user_id())::text, '') <> ''
    and ms.scope = 'organization'
    and not (r.role = any(array['admin', 'contact', 'guest', 'lead', 'member', 'owner']::text[]))
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or ms.id = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    and (nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', '') is null or (ms.id)::text = nullif(((select auth.jwt()) -> 'api_key') ->> 'tenant', ''))
    and coalesce((ms.id)::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (k ->> 'tenant')::uuid, rp.grant_key
  from (select ((select auth.jwt()) -> 'api_key') as k) api_key
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(k -> 'roles') when 'array' then k -> 'roles' else '[]'::jsonb end
  ) r(role)
  join "permdock".role_permissions rp on rp.role = r.role
  where jsonb_typeof(k) = 'object'
    and coalesce((select "permdock".permdock_user_id())::text, '') = ''
    and coalesce(k ->> 'tenant', '') <> ''
    and coalesce((k ->> 'tenant')::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
    and rp.scope = 'organization'
  ) ids(id, grant_key)
  where ((select ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))) or ("permdock".permdock_api_key_allows(ids.grant_key)))
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_by_permission_for (
  p_user       uuid,
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."organization_memberships"."user_id"%type := p_user;
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key)
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key)
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select (ms.id)::uuid, rp.grant_key
  from (
    select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."organization_memberships" m
    where m."user_id" = v_user_0
    group by m."organization_id"
    having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = r.role and rpk.scope = 'organization' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where coalesce(p_user::text, '') <> ''
    and ms.scope = 'organization'
    and coalesce((ms.id)::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (ms.id)::uuid, ck.grant_key
  from (
    select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."organization_memberships" m
    where m."user_id" = v_user_0
    group by m."organization_id"
    having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select k.grant_key
      from (select pdk_c.grant_keys as keys
        from (
          select 0 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id is null and c.scope = 'organization' and c.scope_id is null and c.role = r.role
          union all
          select 1 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id = (ms.id)::uuid and c.scope = 'organization' and (c.scope_id is null or c.scope_id = (ms.id)::text) and c.role = r.role
        ) pdk_c
        order by pdk_c.pri, pdk_c.scope_id nulls last
        limit 1) pdk_e
      cross join lateral unnest(pdk_e.keys) k(grant_key)
      where k.grant_key = any((select pdk_f.keys from pdk_f)::text[])) ck(grant_key)
  where coalesce(p_user::text, '') <> ''
    and ms.scope = 'organization'
    and not (r.role = any(array['admin', 'contact', 'guest', 'lead', 'member', 'owner']::text[]))
    and coalesce((ms.id)::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_ids_by_permission_for (
  p_user        uuid,
  p_permission  text,
  p_conditioned boolean
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_user_0 "public"."organization_memberships"."user_id"%type := p_user;
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'conditioned-allow') g(grant_key)
    where p_conditioned
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'organization', 'conditioned-deny') g(grant_key)
    where p_conditioned
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select (ms.id)::uuid, rp.grant_key
  from (
    select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."organization_memberships" m
    where m."user_id" = v_user_0
    group by m."organization_id"
    having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = r.role and rpk.scope = 'organization' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where coalesce(p_user::text, '') <> ''
    and ms.scope = 'organization'
    and coalesce((ms.id)::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  union
  select (ms.id)::uuid, ck.grant_key
  from (
    select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) as roles, null::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
    from "public"."organization_memberships" m
    where m."user_id" = v_user_0
    group by m."organization_id"
    having jsonb_agg(distinct m."role"::text order by m."role"::text) filter (where m."role"::text is not null) is not null
  ) ms
  cross join lateral jsonb_array_elements_text(
    case jsonb_typeof(ms.roles) when 'array' then ms.roles else '[]'::jsonb end
  ) r(role)
  cross join lateral (select k.grant_key
      from (select pdk_c.grant_keys as keys
        from (
          select 0 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id is null and c.scope = 'organization' and c.scope_id is null and c.role = r.role
          union all
          select 1 as pri, c.scope_id, c.grant_keys
          from "permdock".custom_role_compiled c
          where c.tenant_id = (ms.id)::uuid and c.scope = 'organization' and (c.scope_id is null or c.scope_id = (ms.id)::text) and c.role = r.role
        ) pdk_c
        order by pdk_c.pri, pdk_c.scope_id nulls last
        limit 1) pdk_e
      cross join lateral unnest(pdk_e.keys) k(grant_key)
      where k.grant_key = any((select pdk_f.keys from pdk_f)::text[])) ck(grant_key)
  where coalesce(p_user::text, '') <> ''
    and ms.scope = 'organization'
    and not (r.role = any(array['admin', 'contact', 'guest', 'lead', 'member', 'owner']::text[]))
    and coalesce((ms.id)::uuid in (select s."id" from "public"."organizations" s where s."status"::text = any(array['active']::text[])), false)
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_team_ids_by_permission (
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team') g(grant_key)
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'deny') g(grant_key)
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select ids.id, ids.grant_key
  from (
  select null::uuid, null::text where false -- no team memberships table configured
  ) ids(id, grant_key)
  where ((select ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))) or ("permdock".permdock_api_key_allows(ids.grant_key)))
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_team_ids_by_permission (
  p_permission  text,
  p_conditioned boolean
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'conditioned-allow') g(grant_key)
    where p_conditioned
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'conditioned-deny') g(grant_key)
    where p_conditioned
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select ids.id, ids.grant_key
  from (
  select null::uuid, null::text where false -- no team memberships table configured
  ) ids(id, grant_key)
  where ((select ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))) or ("permdock".permdock_api_key_allows(ids.grant_key)))
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_team_ids_by_permission_for (
  p_user       uuid,
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team') g(grant_key)
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'deny') g(grant_key)
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select null::uuid, null::text where p_user is not null and false -- no team memberships table configured
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_team_ids_by_permission_for (
  p_user        uuid,
  p_permission  text,
  p_conditioned boolean
)
  RETURNS SETOF uuid
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_a(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'conditioned-allow') g(grant_key)
    where p_conditioned
  ),
  pdk_d(grant_key) as materialized (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'conditioned-deny') g(grant_key)
    where p_conditioned
  ),
  pdk_f(keys) as (
    select array(select pdk_a.grant_key from pdk_a union select pdk_d.grant_key from pdk_d)
  ),
  pdk_i(id, grant_key) as materialized (
  select null::uuid, null::text where p_user is not null and false -- no team memberships table configured
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;
