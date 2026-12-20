SET local check_function_bodies = off;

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
  with pdk_i(id, grant_key) as materialized (
  select null::uuid, null::text where p_user is not null and false -- no team memberships table configured
  )
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team') g(grant_key)
  )
  except
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'deny') g(grant_key)
  );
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
  with pdk_i(id, grant_key) as materialized (
  select null::uuid, null::text where p_user is not null and false -- no team memberships table configured
  )
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team') g(grant_key)
    union all
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'conditioned-allow') g(grant_key)
    where p_conditioned
  )
  except
  select i.id from pdk_i i where i.grant_key in (
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'deny') g(grant_key)
    except
    select g.grant_key from "permdock".grant_keys(p_permission, 'team', 'conditioned-deny') g(grant_key)
    where p_conditioned
  );
end;
$function$;
