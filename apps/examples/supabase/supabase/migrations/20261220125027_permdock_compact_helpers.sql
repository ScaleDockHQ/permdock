SET local check_function_bodies = off;

DROP VIEW "permdock"."permission_keys";

DROP FUNCTION "permdock"."permitted_organization_permission_keys"(uuid);

DROP FUNCTION "permdock"."permitted_organization_permission_keys_for"(uuid, uuid);

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys (
  p_id uuid
)
  RETURNS SETOF text
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  COST 1000
  SET search_path TO ''
  AS $function$
  select "permdock".permitted_organization_permission_keys(p_id, null::text[])
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys (
  p_id   uuid,
  p_keys text[]
)
  RETURNS SETOF text
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  SET jit TO 'off'
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_m(key, scope, effect, grant_key) as (
    select k.permission, k.scope, k.effect, k.grant_key
    from "permdock".permission_keys k
    where not k.conditioned and k.scope in ('global', 'organization')
  ),
  pdk_w as (
    select pdk_m.key, pdk_m.scope, pdk_m.effect, pdk_m.grant_key
    from pdk_m
    where p_keys is null or pdk_m.key in (select k.key from pg_catalog.unnest(p_keys) k(key))
  ),
  pdk_g as (
  select g.grant_key
  from (
  select rp.grant_key
  from "permdock".user_roles ur
  cross join lateral "permdock".permdock_role_grant_keys('global', ur.role::text) rp(grant_key)
  where ur.user_id = (select "permdock".permdock_user_id())
  ) g(grant_key)
  where ((((select auth.jwt()) -> 'api_key') is null or ((select auth.jwt()) -> 'api_key') = 'null'::jsonb) and coalesce(((select auth.jwt()) ->> 'client_id'), '') = '' and (((select auth.jwt()) -> 'act') is null or ((select auth.jwt()) -> 'act') = 'null'::jsonb))
  ),
  pdk_s as (
    select pdk_i.grant_key
    from (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = (select "permdock".permdock_user_id())
    and (nullif(((select auth.jwt()) ->> 'tenant_id'), '') is null or m."organization_id"::text = nullif(((select auth.jwt()) ->> 'tenant_id'), ''))
    ) pdk_i(id, grant_key)
    where pdk_i.id = p_id
  ),
  pdk_h as (
    select pdk_w.key, pdk_w.scope, pdk_w.effect
    from pdk_w
    where (pdk_w.scope = 'global' and pdk_w.grant_key in (select pdk_g.grant_key from pdk_g))
      or (pdk_w.scope = 'organization' and pdk_w.grant_key in (select pdk_s.grant_key from pdk_s))
  )
  select distinct pdk_h.key
  from pdk_h
  group by pdk_h.key, pdk_h.scope
  having bool_or(pdk_h.effect = 'allow') and not bool_or(pdk_h.effect = 'deny')
  order by 1;
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys_for (
  p_user uuid,
  p_id   uuid
)
  RETURNS SETOF text
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
  select "permdock".permitted_organization_permission_keys_for(p_user, p_id, null::text[])
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_organization_permission_keys_for (
  p_user uuid,
  p_id   uuid,
  p_keys text[]
)
  RETURNS SETOF text
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  SET jit TO 'off'
  AS $function$
#variable_conflict use_column
begin
  return query
  with pdk_m(key, scope, effect, grant_key) as (
    select k.permission, k.scope, k.effect, k.grant_key
    from "permdock".permission_keys k
    where not k.conditioned and k.scope in ('global', 'organization')
  ),
  pdk_w as (
    select pdk_m.key, pdk_m.scope, pdk_m.effect, pdk_m.grant_key
    from pdk_m
    where p_keys is null or pdk_m.key in (select k.key from pg_catalog.unnest(p_keys) k(key))
  ),
  pdk_g as (
  select rp.grant_key
  from "permdock".user_roles ur
  cross join lateral "permdock".permdock_role_grant_keys('global', ur.role::text) rp(grant_key)
  where ur.user_id = p_user
  ),
  pdk_s as (
    select pdk_i.grant_key
    from (
  select m."organization_id"::uuid, rp.grant_key
  from "public"."organization_members" m
  cross join lateral "permdock".permdock_role_grant_keys('organization', m."role"::text) rp(grant_key)
  where m."user_id" = p_user
    ) pdk_i(id, grant_key)
    where pdk_i.id = p_id
  ),
  pdk_h as (
    select pdk_w.key, pdk_w.scope, pdk_w.effect
    from pdk_w
    where (pdk_w.scope = 'global' and pdk_w.grant_key in (select pdk_g.grant_key from pdk_g))
      or (pdk_w.scope = 'organization' and pdk_w.grant_key in (select pdk_s.grant_key from pdk_s))
  )
  select distinct pdk_h.key
  from pdk_h
  group by pdk_h.key, pdk_h.scope
  having bool_or(pdk_h.effect = 'allow') and not bool_or(pdk_h.effect = 'deny')
  order by 1;
end;
$function$;

CREATE VIEW "permdock"."permission_keys" WITH (security_invoker=true) AS  SELECT permission,
    'organization'::text AS scope,
    'allow'::text AS effect,
    permission AS grant_key,
    false AS conditioned,
    false AS assured,
    NULL::text[] AS acr,
    NULL::text[] AS amr,
    NULL::integer AS max_age
   FROM unnest(ARRAY['project.create'::text, 'project.delete'::text, 'project.list'::text, 'project.read'::text, 'project.update'::text]) u(permission);

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_permission_keys"(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permitted_organization_permission_keys"(uuid) TO "authenticated";

REVOKE ALL ON FUNCTION "permdock"."permitted_organization_permission_keys_for"(uuid, uuid) FROM PUBLIC;

GRANT SELECT ON TABLE "permdock"."permission_keys" TO "authenticated";
