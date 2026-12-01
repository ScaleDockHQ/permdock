SET local check_function_bodies = off;

CREATE OR REPLACE FUNCTION permdock.permdock_compile_custom_roles_for (
  p_owners uuid[],
  p_scopes text[],
  p_roles  text[]
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  r record;
begin
  insert into "permdock".custom_role_version as v (tenant_id, version)
  select distinct u, 1 from unnest(p_owners) u
  on conflict (tenant_id) do update set version = v.version + 1;
  for r in
    select distinct u.own_id, u.scope, u.role, (
      select v.version from "permdock".custom_role_version v where (v.tenant_id = u.own_id or (v.tenant_id is null and u.own_id is null))
    ) as version
    from unnest(p_owners, p_scopes, p_roles) u(own_id, scope, role)
  loop
    perform "permdock".permdock_compile_custom_role(r.own_id, r.scope, r.role, r.version);
  end loop;
  if to_regprocedure('realtime.send(jsonb, text, text, boolean)') is not null then
    for r in
      select v.tenant_id, v.version from "permdock".custom_role_version v
      where v.tenant_id in (select u from unnest(p_owners) u)
        or (v.tenant_id is null and exists (select 1 from unnest(p_owners) u where u is null))
    loop
      execute pg_catalog.format('select %s($1, $2, $3, true)', pg_catalog.to_regprocedure('realtime.send(jsonb, text, text, boolean)')::oid::regproc) using
        jsonb_build_object('tenant', r.tenant_id, 'version', r.version),
        'custom_roles'::text,
        (case when r.tenant_id is null then 'better_supabase:authz' else 'authz-tenant:' || r.tenant_id::text end)::text;
    end loop;
  end if;
end;
$function$;

CREATE INDEX role_permissions_grant_idx ON permdock.role_permissions USING btree (grant_key, effect);
