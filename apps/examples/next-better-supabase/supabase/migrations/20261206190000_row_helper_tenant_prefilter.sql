-- permitted_quotes_rows(p_permission) reads a permission granted through organization
-- roles by the caller's organizations, through the index on organization_id, instead
-- of every organization's quotes (#417).

create or replace function "permdock".permitted_quotes_rows(p_permission text)
returns setof uuid
language sql
stable
security definer
cost 1000
parallel safe
set search_path = ''
as $$
  select r from unnest(array(select "permdock".permitted_organization_ids_by_permission(p_permission, true))) t(id) cross join lateral "permdock".permitted_quotes_rows(p_permission, t.id) r
  where p_permission in ('quotes.create', 'quotes.send', 'quotes.update')
  union all
  (with permdock_hoisted as materialized (
    select
    coalesce((((select auth.jwt()) -> 'api_key')) is null or (((select auth.jwt()) -> 'api_key')) = 'null'::jsonb, false) as key_unlimited
  )
  select "id"::uuid from "public"."quotes" as permdock_row, permdock_hoisted
  where (p_permission in ('quotes.create', 'quotes.send', 'quotes.update')) is not true
    and case p_permission
    when 'quotes.create' then coalesce(("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.create')))), false)
    when 'quotes.delete' then coalesce(((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.delete')))) and (select "permdock".permdock_assurance_met(array['aal2']::text[], null::text[], null::integer))) and ("status" = 'draft')), false)
    when 'quotes.list' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.list')))) or ("customer_id" = any(array(select "permdock".permitted_customer_ids('quotes.list')))) or ((permdock_hoisted.key_unlimited or (select "permdock".permdock_api_key_allows('quotes.list'))) and ("customer_id" = any(array(select "permdock".member_customer_ids()))))), false)
    when 'quotes.read' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.read')))) or ("customer_id" = any(array(select "permdock".permitted_customer_ids('quotes.read'))))), false)
    when 'quotes.send' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.send')))) and ("status" = 'draft')), false)
    when 'quotes.update' then coalesce(("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.update')))), false)
    else "permdock".permitted_quotes_match(permdock_row, p_permission)
  end)
$$;
