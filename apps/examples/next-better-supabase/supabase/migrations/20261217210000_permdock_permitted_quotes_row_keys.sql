-- quotes: every granted or approval-required permission key on each candidate row, callable from a security invoker function
create or replace function "permdock".permitted_quotes_row_keys(p_ids uuid[], p_keys text[] default null)
returns table (id uuid, key text, outcome text)
language plpgsql
stable
security definer
cost 1000
set search_path = ''
as $$
#variable_conflict use_column
declare
  v_row "public"."quotes";
  v_rows "public"."quotes"[] := '{}'::"public"."quotes"[];
  v_id uuid;
begin
  begin
    foreach v_id in array coalesce(p_ids, '{}'::uuid[]) loop
      v_row := null;
      v_row."id" := v_id;
      v_rows := pg_catalog.array_append(v_rows, v_row);
    end loop;
  exception when data_exception then
    v_rows := '{}'::"public"."quotes"[];
    foreach v_id in array p_ids loop
      begin
        v_row := null;
        v_row."id" := v_id;
        v_rows := pg_catalog.array_append(v_rows, v_row);
      exception when data_exception then
        null;
      end;
    end loop;
  end;
  return query
  with permdock_candidates as materialized (
    select * from "public"."quotes" where "id" = any (array(select (r)."id" from pg_catalog.unnest(v_rows) r))
  ),
  permdock_keys(permdock_key) as (
    select u.k from pg_catalog.unnest(array['quotes.approve', 'quotes.create', 'quotes.delete', 'quotes.list', 'quotes.read', 'quotes.send', 'quotes.update']::text[]) u(k)
    where p_keys is null or u.k = any(p_keys)
  )
  select s.id, s.key, s.outcome
  from (
    select
      permdock_candidates."id"::uuid as id,
      k.permdock_key as key,
      case
      when "permdock".permitted_quotes_match(permdock_candidates, k.permdock_key) then 'granted'
      when case k.permdock_key
      when 'quotes.approve' then coalesce((("organization_id" = any(array(select "permdock".permitted_organization_ids('quotes.approve#approval')))) and ("status" = 'sent')), false)
      else false
    end then 'approval-required'
      else null
    end as outcome
    from permdock_candidates
    cross join permdock_keys k
  ) s
  where s.outcome is not null;
end
$$;
revoke execute on function "permdock".permitted_quotes_row_keys(uuid[], text[]) from public, anon;
grant execute on function "permdock".permitted_quotes_row_keys(uuid[], text[]) to authenticated;
