SET local check_function_bodies = off;

DROP POLICY "quotes_delete" ON "public"."quotes";

CREATE OR REPLACE FUNCTION permdock.permdock_assurance_met (
  p_acr     text[],
  p_amr     text[],
  p_max_age integer
)
  RETURNS boolean
  LANGUAGE sql
  STABLE
  SET search_path TO ''
  AS $function$
  with token as (
    select (select auth.jwt()) as claims
  ),
  entries as (
    select
      case jsonb_typeof(e.value)
        when 'string' then e.value #>> '{}'
        when 'object' then e.value ->> 'method'
      end as method,
      case
        when jsonb_typeof(e.value) = 'object'
          and jsonb_typeof(e.value -> 'timestamp') = 'number'
        then (e.value ->> 'timestamp')::numeric
      end as stamped_at
    from token t
    cross join lateral jsonb_array_elements(
      case jsonb_typeof(t.claims -> 'amr')
        when 'array' then t.claims -> 'amr'
        else '[]'::jsonb
      end
    ) as e(value)
  ),
  held as (
    select
      coalesce(array_agg(method) filter (where method is not null and method <> ''), '{}'::text[])
        || case when (select claims ->> 'aal' from token) = 'aal2' then array['mfa'] else '{}'::text[] end
        as methods,
      max(stamped_at) as auth_time
    from entries
  )
  select coalesce(
    (coalesce(cardinality(p_acr), 0) = 0 or (select claims ->> 'aal' from token) = any (p_acr))
    and (coalesce(cardinality(p_amr), 0) = 0 or h.methods @> p_amr)
    and (
      p_max_age is null
      or (h.auth_time is not null and extract(epoch from now()) - h.auth_time <= p_max_age)
    ),
    false
  )
  from held h
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_quotes_match (
  p_row        public.quotes,
  p_permission text
)
  RETURNS boolean
  LANGUAGE plpgsql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
begin
  return (
  with permdock_candidates as (select (p_row).*),
  permdock_hoisted as materialized (
    select
    coalesce((((select auth.jwt()) -> 'api_key')) is null or (((select auth.jwt()) -> 'api_key')) = 'null'::jsonb, false) as key_unlimited
  )
  select exists (select 1 from permdock_candidates, permdock_hoisted where case p_permission
    when 'quotes.create' then coalesce(("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.create')))), false)
    when 'quotes.delete' then coalesce(((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.delete')))) and (select "permdock".permdock_assurance_met(array['aal2']::text[], null::text[], null::integer))) and ("status" = 'draft')), false)
    when 'quotes.list' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.list')))) or ("customer_id" = any(array(select "permdock".permitted_customer_ids('quotes.list')))) or ((permdock_hoisted.key_unlimited or (select "permdock".permdock_api_key_allows('quotes.list'))) and ("customer_id" = any(array(select "permdock".member_customer_ids()))))), false)
    when 'quotes.read' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.read')))) or ("customer_id" = any(array(select "permdock".permitted_customer_ids('quotes.read'))))), false)
    when 'quotes.send' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.send')))) and ("status" = 'draft')), false)
    when 'quotes.update' then coalesce(("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.update')))), false)
    else false
  end)
  );
end;
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_quotes_rows (
  p_permission text
)
  RETURNS SETOF uuid
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
  with permdock_hoisted as materialized (
    select
    coalesce((((select auth.jwt()) -> 'api_key')) is null or (((select auth.jwt()) -> 'api_key')) = 'null'::jsonb, false) as key_unlimited
  )
  select "id"::uuid from "public"."quotes" as permdock_row, permdock_hoisted
  where case p_permission
    when 'quotes.create' then coalesce(("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.create')))), false)
    when 'quotes.delete' then coalesce(((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.delete')))) and (select "permdock".permdock_assurance_met(array['aal2']::text[], null::text[], null::integer))) and ("status" = 'draft')), false)
    when 'quotes.list' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.list')))) or ("customer_id" = any(array(select "permdock".permitted_customer_ids('quotes.list')))) or ((permdock_hoisted.key_unlimited or (select "permdock".permdock_api_key_allows('quotes.list'))) and ("customer_id" = any(array(select "permdock".member_customer_ids()))))), false)
    when 'quotes.read' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.read')))) or ("customer_id" = any(array(select "permdock".permitted_customer_ids('quotes.read'))))), false)
    when 'quotes.send' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.send')))) and ("status" = 'draft')), false)
    when 'quotes.update' then coalesce(("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.update')))), false)
    else "permdock".permitted_quotes_match(permdock_row, p_permission)
  end
$function$;

CREATE OR REPLACE FUNCTION permdock.permitted_quotes_rows (
  p_permission text,
  p_tenant     uuid
)
  RETURNS SETOF uuid
  LANGUAGE sql
  STABLE
  PARALLEL SAFE
  SECURITY DEFINER
  COST 1000
  SET search_path TO ''
  AS $function$
  with permdock_hoisted as materialized (
    select
    coalesce((((select auth.jwt()) -> 'api_key')) is null or (((select auth.jwt()) -> 'api_key')) = 'null'::jsonb, false) as key_unlimited
  )
  select "id"::uuid from "public"."quotes" as permdock_row, permdock_hoisted
  where permdock_row."organization_id" = p_tenant
    and case p_permission
    when 'quotes.create' then coalesce(("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.create')))), false)
    when 'quotes.delete' then coalesce(((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.delete')))) and (select "permdock".permdock_assurance_met(array['aal2']::text[], null::text[], null::integer))) and ("status" = 'draft')), false)
    when 'quotes.list' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.list')))) or ("customer_id" = any(array(select "permdock".permitted_customer_ids('quotes.list')))) or ((permdock_hoisted.key_unlimited or (select "permdock".permdock_api_key_allows('quotes.list'))) and ("customer_id" = any(array(select "permdock".member_customer_ids()))))), false)
    when 'quotes.read' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.read')))) or ("customer_id" = any(array(select "permdock".permitted_customer_ids('quotes.read'))))), false)
    when 'quotes.send' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.send')))) and ("status" = 'draft')), false)
    when 'quotes.update' then coalesce(("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.update')))), false)
    else "permdock".permitted_quotes_match(permdock_row, p_permission)
  end
$function$;

CREATE POLICY "quotes_delete" ON "public"."quotes"
  FOR DELETE
  TO "authenticated"
  USING
    (((organization_id = ANY (ARRAY( SELECT permdock.permitted_organization_ids('quotes.delete'::text) AS permitted_organization_ids))) AND ( SELECT
    permdock.permdock_assurance_met(ARRAY['aal2'::text], NULL::text[], NULL::integer) AS permdock_assurance_met) AND (status = 'draft'::text)));

REVOKE ALL ON FUNCTION "permdock"."permdock_assurance_met"(text[], text[], integer) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "permdock"."permdock_assurance_met"(text[], text[], integer) TO "authenticated";
