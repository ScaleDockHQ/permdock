SET local check_function_bodies = off;

CREATE OR REPLACE FUNCTION permdock.reachable_organization_ids_by_permission (
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  COST 1000
  ROWS 10
  SET search_path TO ''
  AS $function$
  select r.id from "permdock".permitted_organization_ids_by_permission(p_permission, true) r(id)
  union
  select m.id from "permdock".member_organization_ids() m(id)
  where (p_permission = 'quotes.list' and (true))
$function$;

REVOKE ALL ON FUNCTION "permdock"."reachable_organization_ids_by_permission"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."reachable_organization_ids_by_permission"(text) TO "authenticated";
