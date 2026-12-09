SET local check_function_bodies = off;

create or replace function "permdock".permdock_approver_for_ids(p_tenant text, p_resource text, p_permission text)
returns setof uuid
language sql
stable
security definer
cost 100
rows 5
parallel safe
set search_path = ''
as $$
  select (select "permdock".permdock_user_id())
  where (select "permdock".permdock_user_id()) is not null
  union
  select d.delegator
  from "permdock".approval_delegations d
  where d.delegate = (select "permdock".permdock_user_id())
    and d."from" <= now()
    and d."until" > now()
    and d.delegator <> (select "permdock".permdock_user_id())
    and (d.tenant is null or d.tenant::text = p_tenant)
    and (d.permissions is null or p_permission = any (d.permissions))
    and (d.resources is null or p_resource = any (d.resources))
$$;
revoke execute on function "permdock".permdock_approver_for_ids(text, text, text) from public, anon;
grant execute on function "permdock".permdock_approver_for_ids(text, text, text) to authenticated;

create or replace function "permdock".permdock_approver_request_ids(p_requests jsonb, p_kinds jsonb, p_current boolean default false)
returns setof text
language plpgsql
stable
security definer
rows 10
set search_path = ''
as $$
declare
  v_user text := (select "permdock".permdock_user_id())::text;
  v_requests jsonb;
  v_request jsonb;
  v_facts jsonb;
  v_covers jsonb;
  v_cover_facts jsonb;
  v_member text[];
  v_delegator uuid;
begin
  if coalesce(v_user, '') = '' or jsonb_typeof(p_requests) is distinct from 'array' then
    return;
  end if;
  if jsonb_array_length(p_requests) > 5000 then
    raise exception using
      errcode = '54000',
      hint = 'pass at most 5000 requests per call, for example one page of the list',
      message = 'permdock: permdock_approver_request_ids takes at most 5000 requests, got ' || jsonb_array_length(p_requests);
  end if;
  select coalesce(jsonb_agg(jsonb_build_object(
      'id', r.id,
      'within', r.within,
      'requester', r.requester,
      'resource', r.resource,
      'permission', r.permission,
      'approvers', case when p_current then
        jsonb_build_object(
          'kind', 'any-of',
          'of',
          case when r.approvers is null then '[]'::jsonb else jsonb_build_array(r.approvers) end
            || case
              when jsonb_typeof(r.current -> 'users') = 'array' then coalesce(
                (select jsonb_agg(jsonb_build_object('kind', 'user', 'id', u.id)) from jsonb_array_elements_text(r.current -> 'users') u(id)),
                '[]'::jsonb
              )
              else '[]'::jsonb
            end
            || case when r.current -> 'manager' = 'true'::jsonb then '[{"kind": "manager"}]'::jsonb else '[]'::jsonb end
            || case
              when jsonb_typeof(r.current -> 'permission') = 'string'
                then jsonb_build_array(jsonb_build_object('kind', 'permission', 'permission', r.current ->> 'permission'))
              else '[]'::jsonb
            end
        )
        else r.approvers end
    )), '[]'::jsonb)
  into v_requests
  from (
    select e ->> 'id' as id,
      e ->> 'tenant' as within,
      e ->> 'requester' as requester,
      case when k.listed then case when strpos(e ->> 'kind', '.') > 1 then split_part(e ->> 'kind', '.', 1) else e ->> 'kind' end else split_part(e ->> 'kind', '.', 1) end as resource,
      case when k.listed then p_kinds -> (e ->> 'kind') end as approvers,
      e -> 'approvers' as current,
      case when jsonb_typeof(e -> 'permission') = 'string' then e ->> 'permission' end as permission,
      k.listed
    from jsonb_array_elements(p_requests) e,
      lateral (select coalesce(jsonb_typeof(p_kinds) = 'object' and e ->> 'kind' <> '' and p_kinds ? (e ->> 'kind'), false) as listed) k
    where jsonb_typeof(e) = 'object' and e ->> 'id' is not null
  ) r
  where r.listed or p_current;
  if jsonb_array_length(v_requests) = 0 then
    return;
  end if;
  with leaves as (
    select r ->> 'within' as within, l ->> 'permission' as permission
    from jsonb_array_elements(v_requests) r, jsonb_path_query(r -> 'approvers', 'strict $.** ? (@.kind == "permission")') l
  )
  select jsonb_build_object(
    'global', (
      select coalesce(jsonb_object_agg(p.permission, coalesce("permdock".permdock_has_permission(p.permission), false)), '{}'::jsonb)
      from (select distinct l.permission from leaves l where l.within is null and l.permission is not null) p
    ),
    'within', (
      select coalesce(jsonb_object_agg(p.permission, (
        select coalesce(jsonb_agg(i.id::text), '[]'::jsonb)
        from "permdock".permitted_organization_ids_by_permission(p.permission) i(id)
      )), '{}'::jsonb)
      from (select distinct l.permission from leaves l where l.within is not null and l.permission is not null) p
    )
  )
  into v_facts;
  for v_request in select value from jsonb_array_elements(v_requests) loop
    if "permdock".permdock_approver_matches(v_request -> 'approvers', v_request ->> 'within', v_request ->> 'requester', v_user, v_facts) then
      return next v_request ->> 'id';
      continue;
    end if;
    if coalesce(v_request ->> 'requester', '') = '' or v_request ->> 'requester' = v_user then
      continue;
    end if;
    if v_covers is null then
      select coalesce(jsonb_agg(jsonb_build_object('delegator', d.delegator, 'within', d.tenant, 'resources', d.resources, 'permissions', d.permissions)), '[]'::jsonb)
      into v_covers
      from "permdock".approval_delegations d
      where d.delegate = v_user::uuid
        and d.delegator::text <> v_user
        and d."from" <= now()
        and now() < d."until";
    end if;
    if jsonb_array_length(v_covers) = 0 then
      continue;
    end if;
    if v_request ->> 'within' is not null then
      if v_member is null then
        select coalesce(array_agg(m.id::text), '{}') into v_member from "permdock".member_organization_ids() m(id);
      end if;
      if not (v_request ->> 'within' = any (v_member)) then
        continue;
      end if;
    end if;
    for v_delegator in
      select (c ->> 'delegator')::uuid
      from jsonb_array_elements(v_covers) c
      where c ->> 'delegator' <> v_request ->> 'requester'
        and (c ->> 'within' is null or c ->> 'within' = v_request ->> 'within')
        and (c ->> 'resources' is null or c -> 'resources' ? (v_request ->> 'resource'))
        and (jsonb_typeof(c -> 'permissions') is distinct from 'array' or c -> 'permissions' ? coalesce(v_request ->> 'permission', ''))
    loop
      -- Each delegator's facts are read once, over the requests a cover of theirs reaches.
      if v_cover_facts is null then
        if v_member is null then
          select coalesce(array_agg(m.id::text), '{}') into v_member from "permdock".member_organization_ids() m(id);
        end if;
        with applicable as (
          select c ->> 'delegator' as delegator, r
          from jsonb_array_elements(v_covers) c, jsonb_array_elements(v_requests) r
          where coalesce(r ->> 'requester', '') <> ''
            and c ->> 'delegator' <> r ->> 'requester'
            and (c ->> 'within' is null or c ->> 'within' = r ->> 'within')
            and (c ->> 'resources' is null or c -> 'resources' ? (r ->> 'resource'))
            and (jsonb_typeof(c -> 'permissions') is distinct from 'array' or c -> 'permissions' ? coalesce(r ->> 'permission', ''))
            and (r ->> 'within' is null or r ->> 'within' = any (v_member))
        ),
        cover_leaves as (
          select a.delegator, a.r ->> 'within' as within, l ->> 'permission' as permission
          from applicable a, jsonb_path_query(a.r -> 'approvers', 'strict $.** ? (@.kind == "permission")') l
        )
        select coalesce(jsonb_object_agg(d.delegator, jsonb_build_object(
          'global', (
          select coalesce(jsonb_object_agg(p.permission, coalesce("permdock".permdock_has_permission_for(d.delegator::uuid, p.permission), false)), '{}'::jsonb)
          from (select distinct l.permission from cover_leaves l where l.delegator = d.delegator and l.within is null and l.permission is not null) p
        ),
          'within', (
          select coalesce(jsonb_object_agg(p.permission, (
            select coalesce(jsonb_agg(i.id::text), '[]'::jsonb)
            from "permdock".permitted_organization_ids_by_permission_for(d.delegator::uuid, p.permission) i(id)
          )), '{}'::jsonb)
          from (select distinct l.permission from cover_leaves l where l.delegator = d.delegator and l.within is not null and l.permission is not null) p
        )
        )), '{}'::jsonb)
        into v_cover_facts
        from (select distinct a.delegator from applicable a) d;
      end if;
      if "permdock".permdock_approver_matches(v_request -> 'approvers', v_request ->> 'within', v_request ->> 'requester', v_delegator::text, coalesce(v_cover_facts -> v_delegator::text, '{}'::jsonb)) then
        return next v_request ->> 'id';
        exit;
      end if;
    end loop;
  end loop;
end;
$$;
