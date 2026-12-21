SET local check_function_bodies = off;

DROP POLICY "approval_delegations_insert" ON "permdock"."approval_delegations";

DROP POLICY "approval_delegations_update" ON "permdock"."approval_delegations";

CREATE OR REPLACE FUNCTION permdock.permdock_is_approver_by_permission (
  p_approvers  jsonb,
  p_tenant     text,
  p_requester  text,
  p_resource   text,
  p_permission text
)
  RETURNS boolean
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_delegator uuid;
  v_user text := (select "permdock".permdock_user_id())::text;
begin
  if "permdock".permdock_is_approver(p_approvers, p_tenant) then
    return true;
  end if;
  if coalesce(v_user, '') = '' or coalesce(p_requester, '') = '' or v_user = p_requester then
    return false;
  end if;
  if p_tenant is not null and not (p_tenant = any(array(select m.id::text from "permdock".member_organization_ids() m(id)))) then
    return false;
  end if;
  for v_delegator in
    select d.delegator
    from "permdock".approval_delegations d
    where d.delegate = v_user::uuid
      and d.delegator::text <> v_user
      and d.delegator::text <> p_requester
      and d."from" <= now()
      and now() < d."until"
      and (d.tenant is null or d.tenant = p_tenant)
      and (d.permissions is null or p_permission = any (d.permissions))
      and (d.resources is null or p_resource = any (d.resources))
  loop
    if "permdock".permdock_cover_approves(v_delegator, p_approvers, p_tenant, p_requester) then
      return true;
    end if;
  end loop;
  return false;
end;
$function$;

CREATE POLICY "approval_delegations_insert" ON "permdock"."approval_delegations"
  FOR INSERT
  TO "authenticated"
  WITH CHECK (((delegator = ( SELECT permdock.permdock_user_id() AS permdock_user_id)) AND ((tenant IS NULL) OR (tenant = ANY (ARRAY( SELECT (m.id)::text AS id
   FROM permdock.member_organization_ids() m(id)))))));

CREATE POLICY "approval_delegations_update" ON "permdock"."approval_delegations"
  FOR UPDATE
  TO "authenticated"
  USING ((delegator = ( SELECT permdock.permdock_user_id() AS permdock_user_id)))
  WITH CHECK (((delegator = ( SELECT permdock.permdock_user_id() AS permdock_user_id)) AND ((tenant IS NULL) OR (tenant = ANY (ARRAY( SELECT (m.id)::text AS id
   FROM permdock.member_organization_ids() m(id)))))));
