create or replace function "permdock".suspended_in_for(p_user uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
#variable_conflict use_column
declare
  v_user_0 "public"."organization_users"."user_id"%type := p_user;
  v_user_1 "public"."contact_profiles"."user_id"%type := p_user;
  ids jsonb;
begin
  if not coalesce(p_user in (select s."user_id" from "public"."profiles" s where s."disabled_at" is null), false) then
    return '[]'::jsonb;
  end if;
  select coalesce(jsonb_agg(t.tenant order by t.tenant), '[]'::jsonb) into ids
  from (
    select distinct x.tenant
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
        select 'organization'::text as scope, m."organization_id"::text as id, null::jsonb as within, jsonb_agg(distinct mk."key"::text order by mk."key"::text) filter (where mk."key"::text is not null) as roles, 'staff'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
        from "public"."organization_users" m
        join "public"."roles" mk on mk."id" = m."role_id"
        where m."user_id" = v_user_0
          and m."disabled_at" is null
          and exists (select 1 from "public"."profiles" s where s."user_id" = (pg_catalog.jsonb_populate_record(null::"public"."profiles", pg_catalog.jsonb_build_object('user_id', m."user_id")))."user_id" and s."disabled_at" is null)
          and (m."organization_id"::text is null or exists (select 1 from "public"."organizations" s where s."id" = (pg_catalog.jsonb_populate_record(null::"public"."organizations", pg_catalog.jsonb_build_object('id', m."organization_id"::text)))."id" and s."disabled_at" is null))
        group by m."organization_id"
        having jsonb_agg(distinct mk."key"::text order by mk."key"::text) filter (where mk."key"::text is not null) is not null
      ) s
      union all
      select 1 as ord,
        (case when s.scope = 'organization' then s.id else s.within ->> 'organization' end) as tenant,
        jsonb_strip_nulls(jsonb_build_object(
          'scope', s.scope, 'id', s.id, 'within', s.within, 'roles', s.roles, 'via', s.via,
          'expires_at', s.expires_at, 'granted_by', s.granted_by, 'reason', s.reason,
          'member', case when s.member_group is not null then jsonb_build_object('group', s.member_group) end,
          'managed_by', s.managed_by, 'entitlements', s.seats
        )) as entry
      from (
        select 'customer'::text as scope, m."customer_id"::text as id, jsonb_build_object('organization', m."organization_id"::text) as within, jsonb_build_array('customer') as roles, 'contact'::text as via, null::bigint as expires_at, null::text as granted_by, null::text as reason, null::text as member_group, null::text as managed_by, null::jsonb as seats
        from "public"."customer_contacts" m
        join "public"."contact_profiles" mu on mu."id" = m."contact_profile_id"
        where mu."user_id" = v_user_1
          and exists (select 1 from "public"."profiles" s where s."user_id" = (pg_catalog.jsonb_populate_record(null::"public"."profiles", pg_catalog.jsonb_build_object('user_id', mu."user_id")))."user_id" and s."disabled_at" is null)
          and (m."organization_id"::text is null or exists (select 1 from "public"."organizations" s where s."id" = (pg_catalog.jsonb_populate_record(null::"public"."organizations", pg_catalog.jsonb_build_object('id', m."organization_id"::text)))."id" and s."disabled_at" is null))
        group by m."customer_id", m."organization_id"
        having jsonb_build_array('customer') is not null
      ) s
    ) x
    where x.tenant is not null
      and not (x.entry ? 'keep')
      and not exists (select 1 from "public"."organizations" s where s."id"::text = x.tenant and s."disabled_at" is null)
    order by x.tenant
    limit 16
  ) t;
  return ids;
