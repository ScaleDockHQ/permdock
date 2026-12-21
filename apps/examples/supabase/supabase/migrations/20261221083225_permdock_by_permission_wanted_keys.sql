SET local check_function_bodies = off;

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
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = m."role"::text and rpk.scope = 'organization' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where m."user_id" = (select "permdock".permdock_user_id())
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m."organization_id"::text = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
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
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = m."role"::text and rpk.scope = 'organization' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where m."user_id" = (select "permdock".permdock_user_id())
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m."organization_id"::text = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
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
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = m."role"::text and rpk.scope = 'organization' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where m."user_id" = p_user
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
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral (select rpk.grant_key from "permdock".role_permissions rpk where rpk.role = m."role"::text and rpk.scope = 'organization' and rpk.grant_key = any((select pdk_f.keys from pdk_f)::text[])) rp(grant_key)
  where m."user_id" = p_user
  )
  select i.id from pdk_i i where i.grant_key in (select pdk_a.grant_key from pdk_a)
  except
  select i.id from pdk_i i where i.grant_key in (select pdk_d.grant_key from pdk_d);
end;
$function$;
