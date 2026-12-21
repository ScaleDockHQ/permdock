-- better-supabase module: usage
-- @bsb-block usage@10 managed
-- @bsb-hash sha256:0bf3fc69ff45759b8c10a0b27c44043f9ebba7eb8dcc9bf8edc090c4b0acf595
-- Usage counters per tenant, meter and day with idempotent increments, quotas per tenant or plan, within_quota() for policies and consume_quota(), which raises quota_exceeded. reportable_usage() feeds reportUsageToStripe.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

-- Usage per tenant, meter and UTC day. Quotas sum the days of their period.
create table "better_supabase"."usage_counters" (
  "tenant_id"      uuid        not null,
  "meter"          text        not null constraint bsb_usage_counters_meter_check
    check ("meter" ~ '^[a-z][a-z0-9_.:-]{0,63}$'),
  "day"            date        not null,
  "value"          numeric     not null default 0 constraint bsb_usage_counters_value_check
    check ("value" >= 0),
  "reported_value" numeric     not null default 0 constraint bsb_usage_counters_reported_value_check
    check ("reported_value" >= 0),
  "updated_at"     timestamptz not null default now(),
  primary key ("tenant_id", "meter", "day")
);

-- Quantities are numeric, so a meter can count fractions (GB-hours, credits).
alter table "better_supabase"."usage_counters"
  alter column "value" type numeric;

alter table "better_supabase"."usage_counters"
  alter column "reported_value" type numeric;

create index usage_counters_unreported_idx on "better_supabase"."usage_counters" ("day")
  where "value" > "reported_value";

alter table "better_supabase"."usage_counters"
  enable row level security;

revoke all on "better_supabase"."usage_counters" from public, anon, authenticated;

grant select on "better_supabase"."usage_counters" to authenticated;

grant all on "better_supabase"."usage_counters" to service_role;

create policy bsb_usage_counters_read on "better_supabase"."usage_counters"
  for select
  to authenticated
  using ("tenant_id" = any(array(select better_supabase.tenant_ids_with('usage.read'))));

-- One row per idempotency key, so a retried increment counts once.
create table "better_supabase"."usage_events" (
  "tenant_id"       uuid        not null,
  "meter"           text        not null,
  "idempotency_key" text        not null,
  "quantity"        numeric     not null,
  "recorded_at"     timestamptz not null default now(),
  primary key ("tenant_id", "meter", "idempotency_key")
);

alter table "better_supabase"."usage_events"
  alter column "quantity" type numeric;

create index usage_events_recorded_at_idx on "better_supabase"."usage_events" ("recorded_at");

alter table "better_supabase"."usage_events"
  enable row level security;

revoke all on "better_supabase"."usage_events" from public, anon, authenticated;

grant all on "better_supabase"."usage_events" to service_role;

-- A tenant row overrides the plan rows; of several plan rows the highest
-- limit wins. A null limit is unlimited, so it wins over every limit.
create table "better_supabase"."usage_quotas" (
  "id"         uuid        primary key default gen_random_uuid(),
  "tenant_id"  uuid,
  "plan"       text,
  "meter"      text        not null constraint bsb_usage_quotas_meter_check
    check ("meter" ~ '^[a-z][a-z0-9_.:-]{0,63}$'),
  "limit"      numeric     constraint bsb_usage_quotas_limit_check check ("limit" >= 0),
  "period"     text        not null default 'month' constraint bsb_usage_quotas_period_check
    check ("period" in ('day', 'week', 'month', 'year', 'billing')),
  "created_at" timestamptz not null default now(),
  constraint bsb_usage_quotas_check check (("tenant_id" is null) <> ("plan" is null)),
  unique nulls not distinct ("tenant_id", "plan", "meter")
);

alter table "better_supabase"."usage_quotas"
  alter column "limit" type numeric;

alter table "better_supabase"."usage_quotas"
  alter column "limit" drop not null;

alter table "better_supabase"."usage_quotas"
  enable row level security;

revoke all on "better_supabase"."usage_quotas" from public, anon, authenticated;

grant select on "better_supabase"."usage_quotas" to authenticated;

grant all on "better_supabase"."usage_quotas" to service_role;

create policy bsb_usage_quotas_read on "better_supabase"."usage_quotas"
  for select
  to authenticated
  using
    ("tenant_id" is null or "tenant_id" = any(array(select
    better_supabase.tenant_ids_with('usage.read'))));

-- The quota that applies to each pair of tenants and meters that has one. It
-- resolves each distinct tenant's plans once, then picks a quota per pair in
-- the order usage_quota uses: the tenant's own row, then the highest plan
-- limit, where a null (unlimited) limit is highest. A tenant's entitlements
-- and plans are read only when a plan quota on these meters exists, as
-- usage_quota did before.
create or replace function "better_supabase"."usage_quotas_for" (
  tenants uuid[],
  meters  text[]
)
  RETURNS TABLE (
    tenant      uuid,
    meter       text,
    quota_limit numeric,
    period      text
  )
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  with t as materialized (
    select d.tenant, case when exists (select 1 from "better_supabase"."usage_quotas" pq where pq."meter" = any (usage_quotas_for.meters) and pq."tenant_id" is null and pq."plan" <> '*') then better_supabase.tenant_entitlements(d.tenant)::text[] end as entitled
    from (select distinct u.tenant from unnest(usage_quotas_for.tenants) u(tenant) where u.tenant is not null) d
  )
  select distinct on (t.tenant, q."meter") t.tenant, q."meter", q."limit", q."period"
  from t
  join "better_supabase"."usage_quotas" q on q."meter" = any (usage_quotas_for.meters)
    and (q."tenant_id" = t.tenant or (q."tenant_id" is null and (q."plan" = '*' or q."plan" = any (t.entitled))))
  order by t.tenant, q."meter", (q."tenant_id" is not null) desc, q."limit" desc nulls first
$$;

-- The quota that applies to tenant and meter, or no row. An unlimited quota
-- is a row with a null quota_limit.
create or replace function "better_supabase"."usage_quota" (
  tenant uuid,
  meter  text
)
  RETURNS TABLE (
    quota_limit numeric,
    period      text
  )
  language sql
  stable
  security invoker
  set search_path = ''
  as $$
  select q.quota_limit, q.period
  from "better_supabase"."usage_quotas_for"(array[usage_quota.tenant], array[usage_quota.meter]) q
$$;

-- Sets the quota of one tenant or one plan (exactly one of them) on a meter;
-- a null quota_limit is unlimited. A tenant quota overrides the plan's.
create or replace function "better_supabase"."set_usage_quota" (
  tenant      uuid,
  plan        text,
  meter       text,
  quota_limit numeric,
  period      text    default 'month'
)
  returns void
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_variable
declare
  changed integer;
begin
  if (tenant is null) = (plan is null) then
    raise exception 'set_usage_quota needs a tenant or a plan, not both' using errcode = '22023', hint = 'USAGE_QUOTA_TARGET';
  end if;
  update "better_supabase"."usage_quotas" q
  set "limit" = quota_limit, "period" = coalesce(period, 'month')
  where q."meter" = meter
    and (q."tenant_id" = tenant or (q."tenant_id" is null and tenant is null))
    and (q."plan" = plan or (q."plan" is null and plan is null));
  if not found then
    insert into "better_supabase"."usage_quotas" ("tenant_id", "plan", "meter", "limit", "period")
    values (tenant, plan, meter, quota_limit, coalesce(period, 'month'));
  end if;
end
$$;

-- Removes the quota of one tenant or plan on a meter; true when there was one.
create or replace function "better_supabase"."delete_usage_quota" (
  tenant uuid,
  plan   text,
  meter  text
)
  returns boolean
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_variable
begin
  if (tenant is null) = (plan is null) then
    raise exception 'delete_usage_quota needs a tenant or a plan, not both' using errcode = '22023', hint = 'USAGE_QUOTA_TARGET';
  end if;
  delete from "better_supabase"."usage_quotas" q
  where q."meter" = meter
    and (q."tenant_id" = tenant or (q."tenant_id" is null and tenant is null))
    and (q."plan" = plan or (q."plan" is null and plan is null));
  return found;
end
$$;

-- The window of a period for tenant: the current UTC day, week, month or
-- year, or with 'billing' the app's usage_billing_period(tenant) (the
-- subscription's current period, say), falling back to the month.
create or replace function "better_supabase"."usage_window" (
  tenant uuid,
  period text default 'month'
)
  RETURNS TABLE (
    starts_at timestamptz,
    ends_at   timestamptz
  )
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
declare
  v_period text := coalesce(usage_window.period, 'month');
  v_start timestamptz;
  v_end timestamptz;
begin
  if v_period = 'billing' then
    if to_regprocedure('"public"."usage_billing_period"(uuid)') is not null then
      -- Not a literal name, so plpgsql_check passes without the hook.
      execute format('select h.starts_at, h.ends_at from %s($1) h', to_regprocedure('"public"."usage_billing_period"(uuid)')::oid::regproc)
        into v_start, v_end using usage_window.tenant;
    end if;
    if v_start is null or v_end is null or v_end <= v_start then
      v_period := 'month';
      v_start := null;
    end if;
  end if;
  if v_start is null then
    v_start := date_trunc(v_period, now() at time zone 'utc') at time zone 'utc';
    v_end := v_start + ('1 ' || v_period)::interval;
  end if;
  return query select v_start, v_end;
end;
$$;

-- The first UTC day of the window of period that holds day, which can be
-- in an earlier window than now. Earlier billing periods are assumed to be as
-- long as the current one; past 120 of them it falls back to the month.
create or replace function "better_supabase"."usage_window_start" (
  tenant uuid,
  period text,
  day    date
)
  returns date
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
declare
  v_start timestamptz;
  v_end timestamptz;
  v_length interval;
  v_steps integer := 0;
begin
  if usage_window_start.period is null then
    return usage_window_start.day;
  end if;
  if usage_window_start.period <> 'billing' then
    return date_trunc(usage_window_start.period, usage_window_start.day)::date;
  end if;
  select w.starts_at, w.ends_at into v_start, v_end
  from "better_supabase"."usage_window"(usage_window_start.tenant, 'billing') w;
  v_length := age(v_end, v_start);
  while usage_window_start.day < (v_start at time zone 'utc')::date and v_steps < 120 loop
    v_start := v_start - v_length;
    v_steps := v_steps + 1;
  end loop;
  if usage_window_start.day < (v_start at time zone 'utc')::date then
    return date_trunc('month', usage_window_start.day)::date;
  end if;
  return (v_start at time zone 'utc')::date;
end;
$$;

-- Usage of meter in the current window of period, counted by UTC day.
create or replace function "better_supabase"."usage_used" (
  tenant uuid,
  meter  text,
  period text default 'month'
)
  returns numeric
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select coalesce(sum(c."value"), 0)::numeric
  from "better_supabase"."usage_counters" c, "better_supabase"."usage_window"(usage_used.tenant, usage_used.period) w
  where c."tenant_id" = usage_used.tenant
    and c."meter" = usage_used.meter
    and c."day" >= (w.starts_at at time zone 'utc')::date
    and c."day" < greatest((w.ends_at at time zone 'utc')::date, (w.starts_at at time zone 'utc')::date + 1)
$$;

-- The meter catalog (options.meters): meter to { unit, category, label }.
create or replace function "better_supabase"."usage_meters"()
  returns jsonb
  language sql
  immutable
  set search_path = ''
  as $$
  select '{}'::jsonb
$$;

-- { meter, used, limit, remaining, unlimited, period, resets_at, starts_at }.
-- limit and remaining are null without a quota and for an unlimited one. The
-- quota, the window and the used sum are one query. Needs usage.read, like
-- usage_overview.
create or replace function "better_supabase"."usage_status" (
  tenant uuid,
  meter  text
)
  returns jsonb
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', tenant, 'usage.read'), false)) then
    raise exception 'Not allowed to read usage in this tenant' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  return (
    with quota as (
      select q."limit" as quota_limit, q."period" as period
      from "better_supabase"."usage_quotas" q
      where q."meter" = usage_status.meter
        and (q."tenant_id" = usage_status.tenant or (q."tenant_id" is null and (q."plan" = '*' or q."plan" = any (better_supabase.tenant_entitlements(tenant)))))
      order by (q."tenant_id" is not null) desc, q."limit" desc nulls first
      limit 1
    ),
    win as (
      select w.starts_at, w.ends_at
      from "better_supabase"."usage_window"(usage_status.tenant, coalesce((select quota.period from quota), 'month')) w
    ),
    used as (
      select coalesce(sum(c."value"), 0)::numeric as used
      from "better_supabase"."usage_counters" c
      cross join win w
      where c."tenant_id" = usage_status.tenant
        and c."meter" = usage_status.meter
        and c."day" >= (w.starts_at at time zone 'utc')::date
        and c."day" < greatest((w.ends_at at time zone 'utc')::date, (w.starts_at at time zone 'utc')::date + 1)
    )
    select jsonb_build_object(
      'meter', usage_status.meter,
      'used', (select used.used from used),
      'limit', (select quota.quota_limit from quota),
      'remaining', case
        when (select quota.quota_limit from quota) is null then null
        else greatest((select quota.quota_limit from quota) - (select used.used from used), 0)
      end,
      'unlimited', (select quota.period from quota) is not null and (select quota.quota_limit from quota) is null,
      'period', coalesce((select quota.period from quota), 'month'),
      'resets_at', (select win.ends_at from win),
      'starts_at', (select win.starts_at from win)
    ) || coalesce("better_supabase"."usage_meters"() -> usage_status.meter, '{}'::jsonb)
  );
end;
$$;

-- { used, limit, remaining, resets_at } for one meter, without the catalog.
create or replace function "better_supabase"."usage_remaining" (
  tenant uuid,
  meter  text
)
  returns jsonb
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', tenant, 'usage.read'), false)) then
    raise exception 'Not allowed to read usage in this tenant' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  return (
    with quota as (
      select q."limit" as quota_limit, q."period" as period
      from "better_supabase"."usage_quotas" q
      where q."meter" = usage_remaining.meter
        and (q."tenant_id" = usage_remaining.tenant or (q."tenant_id" is null and (q."plan" = '*' or q."plan" = any (better_supabase.tenant_entitlements(tenant)))))
      order by (q."tenant_id" is not null) desc, q."limit" desc nulls first
      limit 1
    ),
    win as (
      select w.starts_at, w.ends_at
      from "better_supabase"."usage_window"(usage_remaining.tenant, coalesce((select quota.period from quota), 'month')) w
    ),
    used as (
      select coalesce(sum(c."value"), 0)::numeric as used
      from "better_supabase"."usage_counters" c
      cross join win w
      where c."tenant_id" = usage_remaining.tenant
        and c."meter" = usage_remaining.meter
        and c."day" >= (w.starts_at at time zone 'utc')::date
        and c."day" < greatest((w.ends_at at time zone 'utc')::date, (w.starts_at at time zone 'utc')::date + 1)
    )
    select jsonb_build_object(
      'used', (select used.used from used),
      'limit', (select quota.quota_limit from quota),
      'remaining', case
        when (select quota.quota_limit from quota) is null then null
        else greatest((select quota.quota_limit from quota) - (select used.used from used), 0)
      end,
      'resets_at', (select win.ends_at from win)
    )
  );
end;
$$;

-- One row per meter: the tenant's plans and entitlements read once, the quota
-- resolved once, the window once per distinct period, and the counters summed
-- in one grouped join. The catalog is read once.
create or replace function "better_supabase"."usage_overview" (
  tenant uuid
)
  returns jsonb
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', tenant, 'usage.read'), false)) then
    raise exception 'Not allowed to read usage in this tenant' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  return (
    with scoped as materialized (
      select q.* from "better_supabase"."usage_quotas" q
      where q."tenant_id" = usage_overview.tenant
        or (q."tenant_id" is null and (q."plan" = '*' or q."plan" = any ((select better_supabase.tenant_entitlements(usage_overview.tenant))::text[])))
    ),
    meters as (
      select jsonb_object_keys("better_supabase"."usage_meters"()) as meter
      union
      select q."meter" from scoped q
      union
      select distinct c."meter" from "better_supabase"."usage_counters" c
      where c."tenant_id" = usage_overview.tenant
    ),
    quota as (
      select distinct on (q."meter")
        q."meter" as meter,
        q."limit" as quota_limit,
        q."period" as period
      from scoped q
      join meters m on m.meter = q."meter"
      order by q."meter", (q."tenant_id" is not null) desc, q."limit" desc nulls first
    ),
    chosen as (
      select m.meter,
        quota.quota_limit,
        quota.period as quota_period,
        coalesce(quota.period, 'month') as period
      from meters m
      left join quota on quota.meter = m.meter
    ),
    win as (
      select p.period, w.starts_at, w.ends_at
      from (select distinct chosen.period from chosen) p
      cross join lateral "better_supabase"."usage_window"(usage_overview.tenant, p.period) w
    ),
    used as (
      select ch.meter, coalesce(sum(c."value"), 0)::numeric as used
      from chosen ch
      join win w on w.period = ch.period
      left join "better_supabase"."usage_counters" c
        on c."tenant_id" = usage_overview.tenant
        and c."meter" = ch.meter
        and c."day" >= (w.starts_at at time zone 'utc')::date
        and c."day" < greatest((w.ends_at at time zone 'utc')::date, (w.starts_at at time zone 'utc')::date + 1)
      group by ch.meter
    ),
    catalog as (
      select "better_supabase"."usage_meters"() as meters
    )
    select coalesce(jsonb_agg(
      jsonb_build_object(
        'meter', ch.meter,
        'used', u.used,
        'limit', ch.quota_limit,
        'remaining', case
          when ch.quota_limit is null then null
          else greatest(ch.quota_limit - u.used, 0)
        end,
        'unlimited', ch.quota_period is not null and ch.quota_limit is null,
        'period', ch.period,
        'resets_at', w.ends_at,
        'starts_at', w.starts_at
      ) || coalesce(catalog.meters -> ch.meter, '{}'::jsonb)
      order by ch.meter
    ), '[]'::jsonb)
    from chosen ch
    join used u on u.meter = ch.meter
    join win w on w.period = ch.period
    cross join catalog
  );
end;
$$;

-- For policies: whether quantity more fits the tenant's quota. False for a
-- caller outside the tenant, so it can't probe another tenant's usage.
--   with check (better_supabase.within_quota(organization_id, 'projects'))
create or replace function "better_supabase"."within_quota" (
  tenant   uuid,
  meter    text,
  quantity bigint default 1
)
  returns boolean
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
declare
  quota record;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or tenant::text in (select t.id::text from permdock.member_organization_ids() as t(id))) then
    return false;
  end if;
  select * into quota from "better_supabase"."usage_quota"(tenant, meter);
  if quota.quota_limit is null then
    return true;
  end if;
  return "better_supabase"."usage_used"(tenant, meter, quota.period) + quantity <= quota.quota_limit;
end;
$$;

-- Adds quantity once per idempotency key, for usage.record or the service
-- role. Returns { recorded, used, today }: recorded is false for a key seen
-- before, used is the usage in the quota's period and today the UTC day's. With options.history, also keeps
-- who (the caller, or actor for the service role) and what (source,
-- metadata) used it.
create or replace function "better_supabase"."record_usage" (
  tenant          uuid,
  meter           text,
  quantity        numeric default 1,
  idempotency_key text    default null,
  source          text    default null,
  metadata        jsonb   default null,
  actor           uuid    default null
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_column
declare
  today date := (now() at time zone 'utc')::date;
  v_today numeric;
  v_period text;
begin
  if not (permdock.permdock_actor_may_write() and (select better_supabase.support_session_live())) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', tenant, 'usage.record'), false)) then
    raise exception 'Not allowed to record usage in this tenant' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  if quantity is null or quantity < 0 then
    raise exception 'quantity must be zero or more' using errcode = '22023', hint = 'USAGE_QUANTITY';
  end if;
  if idempotency_key is not null then
    insert into "better_supabase"."usage_events" ("tenant_id", "meter", "idempotency_key", "quantity")
    values (tenant, meter, idempotency_key, quantity)
    on conflict do nothing;
    if not found then
      return (select jsonb_build_object('recorded', false, 'used', s.used, 'today', case when s.period = 'day' then s.used else "better_supabase"."usage_used"(tenant, meter, 'day') end) from (select p.period, "better_supabase"."usage_used"(tenant, meter, p.period) as used from (select coalesce((select q.period from "better_supabase"."usage_quota"(tenant, meter) q), 'month') as period) p) s);
    end if;
  end if;
  insert into "better_supabase"."usage_counters" as c ("tenant_id", "meter", "day", "value")
  values (tenant, meter, today, quantity)
  on conflict ("tenant_id", "meter", "day") do update
    set "value" = c."value" + excluded."value", "updated_at" = now()
  returning c."value" into v_today;
  v_period := coalesce((select q.period from "better_supabase"."usage_quota"(tenant, meter) q), 'month');
  return jsonb_build_object(
    'recorded', true,
    'used', case when v_period = 'day' then v_today else "better_supabase"."usage_used"(tenant, meter, v_period) end,
    'today', v_today
  );
end;
$$;

-- Like record_usage, but first checks the quota and raises quota_exceeded
-- (SQLSTATE BSQ29) without recording when quantity does not fit. A transaction
-- lock per tenant and meter, not today's counter row, serializes the calls, so
-- calls on either side of UTC midnight cannot both take the last unit.
create or replace function "better_supabase"."consume_quota" (
  tenant          uuid,
  meter           text,
  quantity        numeric default 1,
  idempotency_key text    default null,
  source          text    default null,
  metadata        jsonb   default null,
  actor           uuid    default null
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_column
declare
  today date := (now() at time zone 'utc')::date;
  quota record;
  used numeric;
  v_today numeric;
  v_period text;
  win record;
begin
  if not (permdock.permdock_actor_may_write() and (select better_supabase.support_session_live())) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', tenant, 'usage.record'), false)) then
    raise exception 'Not allowed to record usage in this tenant' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  if quantity is null or quantity < 0 then
    raise exception 'quantity must be zero or more' using errcode = '22023', hint = 'USAGE_QUANTITY';
  end if;
  perform pg_advisory_xact_lock(hashtext('better_supabase.consume_quota'), hashtext(tenant::text || '/' || meter));
  if idempotency_key is not null and exists (
    select 1 from "better_supabase"."usage_events" e
    where e."tenant_id" = consume_quota.tenant and e."meter" = consume_quota.meter and e."idempotency_key" = consume_quota.idempotency_key
  ) then
    return (select jsonb_build_object('recorded', false, 'used', s.used, 'today', case when s.period = 'day' then s.used else "better_supabase"."usage_used"(tenant, meter, 'day') end) from (select p.period, "better_supabase"."usage_used"(tenant, meter, p.period) as used from (select coalesce((select q.period from "better_supabase"."usage_quota"(tenant, meter) q), 'month') as period) p) s);
  end if;
  select * into quota from "better_supabase"."usage_quota"(tenant, meter);
  v_period := coalesce(quota.period, 'month');
  if quota.quota_limit is not null then
    used := "better_supabase"."usage_used"(tenant, meter, v_period);
    if used + quantity > quota.quota_limit then
      select * into win from "better_supabase"."usage_window"(tenant, v_period);
      raise exception 'Quota for % exceeded', meter using
        errcode = 'BSQ29',
        hint = 'QUOTA_EXCEEDED',
        detail = jsonb_build_object(
          'meter', meter,
          'limit', quota.quota_limit,
          'used', used,
          'retry_after', greatest(1, ceil(extract(epoch from win.ends_at - now()))::integer)
        )::text;
    end if;
  end if;
  if idempotency_key is not null then
    insert into "better_supabase"."usage_events" ("tenant_id", "meter", "idempotency_key", "quantity")
    values (tenant, meter, idempotency_key, quantity)
    on conflict do nothing;
  end if;
  insert into "better_supabase"."usage_counters" as c ("tenant_id", "meter", "day", "value")
  values (tenant, meter, today, quantity)
  on conflict ("tenant_id", "meter", "day") do update
    set "value" = c."value" + excluded."value", "updated_at" = now()
  returning c."value" into v_today;
  return jsonb_build_object(
    'recorded', true,
    'used', case
      when used is not null then used + quantity
      when v_period = 'day' then v_today
      else "better_supabase"."usage_used"(tenant, meter, v_period)
    end,
    'today', v_today
  );
end;
$$;

-- Records several meters at once, all or none: entries is [{ meter, quantity }],
-- each checked against its quota first when check is true (a quota_exceeded
-- on one records nothing). idempotency_key is per batch. Returns { recorded,
-- used: { meter: usage in its quota period }, today: { meter: today's usage } }.
create or replace function "better_supabase"."record_usage_batch" (
  tenant          uuid,
  entries         jsonb,
  idempotency_key text  default null,
  "check" boolean default false,
  source          text  default null,
  metadata        jsonb default null,
  actor           uuid  default null
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
declare
  entry jsonb;
  outcome jsonb;
  recorded boolean := false;
  used jsonb := '{}';
  today_used jsonb := '{}';
begin
  -- A JSON text of the array, as a transport that sends arrays as text passes it.
  if jsonb_typeof(entries) = 'string' then
    entries := (entries #>> '{}')::jsonb;
  end if;
  if jsonb_typeof(entries) <> 'array' or jsonb_array_length(entries) = 0 then
    raise exception 'entries must be a non-empty array of { meter, quantity }' using errcode = '22023', hint = 'USAGE_ENTRIES';
  end if;
  for entry in select value from jsonb_array_elements(entries) loop
    if jsonb_typeof(entry -> 'meter') <> 'string' then
      raise exception 'Every entry needs a meter' using errcode = '22023', hint = 'USAGE_ENTRIES';
    end if;
    if record_usage_batch."check" then
      outcome := "better_supabase"."consume_quota"(tenant, entry ->> 'meter', coalesce((entry ->> 'quantity')::numeric, 1),
        case when idempotency_key is null then null else idempotency_key || ':' || (entry ->> 'meter') end,
        source, metadata, actor);
    else
      outcome := "better_supabase"."record_usage"(tenant, entry ->> 'meter', coalesce((entry ->> 'quantity')::numeric, 1),
        case when idempotency_key is null then null else idempotency_key || ':' || (entry ->> 'meter') end,
        source, metadata, actor);
    end if;
    recorded := recorded or (outcome ->> 'recorded')::boolean;
    used := used || jsonb_build_object(entry ->> 'meter', outcome -> 'used');
    today_used := today_used || jsonb_build_object(entry ->> 'meter', outcome -> 'today');
  end loop;
  return jsonb_build_object('recorded', recorded, 'used', used, 'today', today_used);
end;
$$;

-- Server-side, for reportUsageToStripe: counters with unreported usage, with
-- the quota that includes some of it (included, null without a quota) and the
-- usage of the earlier days of that quota's window (window_before), so the
-- report can send only the overage. skip_meters and skip_tenants leave out
-- counters the report can't send yet, so they don't fill every batch.
create or replace function "better_supabase"."unreported_usage" (
  max_rows     integer default 500,
  skip_meters  text[]  default '{}',
  skip_tenants uuid[]  default '{}'
)
  returns jsonb
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  with c as materialized (
    select * from "better_supabase"."usage_counters" c
    where c."value" > c."reported_value"
      and c."meter" <> all (coalesce(unreported_usage.skip_meters, '{}'))
      and c."tenant_id" <> all (coalesce(unreported_usage.skip_tenants, '{}'))
    order by c."day"
    limit max_rows
  ),
  tenants as materialized (
    select t.tenant, better_supabase.tenant_entitlements(t.tenant)::text[] as entitled
    from (select distinct c."tenant_id" as tenant from c) t
  ),
  quota as materialized (
    select distinct on (p.tenant, p.meter) p.tenant, p.meter, q."limit" as quota_limit, q."period" as period
    from (select distinct c."tenant_id" as tenant, c."meter" as meter from c) p
    join tenants t on t.tenant = p.tenant
    join "better_supabase"."usage_quotas" q on q."meter" = p.meter
      and (q."tenant_id" = p.tenant or (q."tenant_id" is null and (q."plan" = '*' or q."plan" = any (t.entitled))))
    order by p.tenant, p.meter, (q."tenant_id" is not null) desc, q."limit" desc nulls first
  ),
  win as materialized (
    select d.tenant, d.period, d.day, "better_supabase"."usage_window_start"(d.tenant, d.period, d.day) as since
    from (
      select distinct c."tenant_id" as tenant, q.period, c."day" as day
      from c
      left join quota q on q.tenant = c."tenant_id" and q.meter = c."meter"
    ) d
  )
  select coalesce(jsonb_agg(jsonb_build_object(
    'organization_id', c."tenant_id",
    'meter', c."meter",
    'day', c."day",
    'value', c."value",
    'reported_value', c."reported_value",
    'included', q.quota_limit,
    'unlimited', q.period is not null and q.quota_limit is null,
    'window_before', (
      select coalesce(sum(o."value"), 0)
      from "better_supabase"."usage_counters" o
      where o."tenant_id" = c."tenant_id" and o."meter" = c."meter"
        and o."day" < c."day"
        and o."day" >= w.since
    )
  ) order by c."day", c."meter"), '[]'::jsonb)
  from c
  left join quota q on q.tenant = c."tenant_id" and q.meter = c."meter"
  join win w on w.tenant = c."tenant_id" and w.period is not distinct from q.period and w.day = c."day"
$$;

-- Marks a counter as reported up to value; never moves it backwards.
create or replace function "better_supabase"."mark_usage_reported" (
  tenant uuid,
  meter  text,
  day    date,
  value  numeric
)
  returns boolean
  language sql
  security definer
  set search_path = ''
  as $$
  with updated as (
    update "better_supabase"."usage_counters" c set "reported_value" = greatest(c."reported_value", mark_usage_reported.value)
    where c."tenant_id" = mark_usage_reported.tenant
      and c."meter" = mark_usage_reported.meter
      and c."day" = mark_usage_reported.day
    returning 1
  )
  select exists (select 1 from updated)
$$;

create or replace function "better_supabase"."reportable_usage" (
  max_rows     integer default 500,
  meters       text[]  default null,
  tenants      uuid[]  default null,
  max_age_days integer default 34
)
  returns jsonb
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
declare
  oldest date := current_date - greatest(coalesce(reportable_usage.max_age_days, 34), 0);
  report jsonb;
begin
  with pending as materialized (
    select c."tenant_id" as tenant, c."meter" as meter
    from "better_supabase"."usage_counters" c
    where c."value" > c."reported_value"
      and c."day" >= oldest
  ),
  payer as materialized (
    select p.tenant, case when reportable_usage.tenants is null then better_supabase.tenant_stripe_customer(p.tenant) end as customer
    from (select distinct pending.tenant from pending) p
  ),
  eligible as materialized (
    select payer.tenant, payer.customer
    from payer
    where case
      when reportable_usage.tenants is null then payer.customer is not null
      else payer.tenant = any (reportable_usage.tenants)
    end
  ),
  c as materialized (
    select c.*, e.customer as stripe_customer
    from "better_supabase"."usage_counters" c
    join eligible e on e.tenant = c."tenant_id"
    where c."value" > c."reported_value"
      and c."day" >= oldest
      and (reportable_usage.meters is null or c."meter" = any (reportable_usage.meters))
    order by c."day"
    limit greatest(coalesce(reportable_usage.max_rows, 500), 0)
  ),
  billed as materialized (
    select b.tenant, better_supabase.tenant_entitlements(b.tenant)::text[] as entitled
    from (select distinct c."tenant_id" as tenant from c) b
  ),
  quota as materialized (
    select distinct on (p.tenant, p.meter) p.tenant, p.meter, q."limit" as quota_limit, q."period" as period
    from (select distinct c."tenant_id" as tenant, c."meter" as meter from c) p
    join billed t on t.tenant = p.tenant
    join "better_supabase"."usage_quotas" q on q."meter" = p.meter
      and (q."tenant_id" = p.tenant or (q."tenant_id" is null and (q."plan" = '*' or q."plan" = any (t.entitled))))
    order by p.tenant, p.meter, (q."tenant_id" is not null) desc, q."limit" desc nulls first
  ),
  win as materialized (
    select d.tenant, d.period, d.day, "better_supabase"."usage_window_start"(d.tenant, d.period, d.day) as since
    from (
      select distinct c."tenant_id" as tenant, q.period, c."day" as day
      from c
      left join quota q on q.tenant = c."tenant_id" and q.meter = c."meter"
    ) d
  ),
  verdict as materialized (
    select p.tenant, p.meter,
      (reportable_usage.meters is null or p.meter = any (reportable_usage.meters)) as meter_ok,
      exists (select 1 from eligible e where e.tenant = p.tenant) as tenant_ok
    from pending p
  )
  select jsonb_build_object(
    'rows', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'organization_id', c."tenant_id",
        'meter', c."meter",
        'day', c."day",
        'value', c."value",
        'reported_value', c."reported_value",
        'customer', c.stripe_customer,
        'included', q.quota_limit,
        'unlimited', q.period is not null and q.quota_limit is null,
        'window_before', (
          select coalesce(sum(o."value"), 0)
          from "better_supabase"."usage_counters" o
          where o."tenant_id" = c."tenant_id" and o."meter" = c."meter"
            and o."day" < c."day"
            and o."day" >= w.since
        )
      ) order by c."day", c."meter"), '[]'::jsonb)
      from c
      left join quota q on q.tenant = c."tenant_id" and q.meter = c."meter"
      join win w on w.tenant = c."tenant_id" and w.period is not distinct from q.period and w.day = c."day"
    ),
    'skipped', (select count(*) from verdict v where not (v.meter_ok and v.tenant_ok)),
    'skippedMeters', (select coalesce(jsonb_agg(distinct v.meter), '[]'::jsonb) from verdict v where not v.meter_ok),
    'skippedTenants', (select count(distinct v.tenant) from verdict v where v.meter_ok and not v.tenant_ok),
    'expired', (
      select count(*) from "better_supabase"."usage_counters" c
      where c."value" > c."reported_value"
        and c."day" < oldest
    )
  )
  into report;
  return report;
end;
$$;

create or replace function "better_supabase"."unreported_usage_scope" (
  max_age_days integer default 34
)
  returns jsonb
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  with pending as materialized (
    select c."tenant_id" as tenant, c."meter" as meter, c."day" as day
    from "better_supabase"."usage_counters" c
    where c."value" > c."reported_value"
      and c."day" >= current_date - greatest(coalesce(unreported_usage_scope.max_age_days, 34), 0)
  )
  select jsonb_build_object(
    'meters', (select coalesce(jsonb_agg(distinct p.meter), '[]'::jsonb) from pending p),
    'tenants', (
      select coalesce(jsonb_agg(t.tenant order by t.first, t.tenant), '[]'::jsonb)
      from (select p.tenant, min(p.day) as first from pending p group by p.tenant) t
    )
  )
$$;

create or replace function "better_supabase"."mark_usage_reported_batch" (
  entries jsonb
)
  returns integer
  language sql
  security definer
  set search_path = ''
  as $$
  with e as (
    select x.organization_id as tenant, x.meter, x.day, max(x.value) as value
    from jsonb_to_recordset(
      case when jsonb_typeof(mark_usage_reported_batch.entries) = 'string'
        then (mark_usage_reported_batch.entries #>> '{}')::jsonb
        else mark_usage_reported_batch.entries
      end
    ) as x(organization_id uuid, meter text, day date, value numeric)
    group by x.organization_id, x.meter, x.day
  ),
  updated as (
    update "better_supabase"."usage_counters" c set "reported_value" = greatest(c."reported_value", e.value)
    from e
    where c."tenant_id" = e.tenant
      and c."meter" = e.meter
      and c."day" = e.day
    returning 1
  )
  select count(*)::integer from updated
$$;

-- A tenant's usage history, newest first, of one meter when given, before
-- before_id for the next page. [] without options.history. Needs usage.read.
create or replace function "better_supabase"."usage_history" (
  tenant    uuid,
  meter     text    default null,
  max_rows  integer default 100,
  before_id bigint  default null
)
  returns jsonb
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', tenant, 'usage.read'), false)) then
    raise exception 'Not allowed to read usage in this tenant' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  return '[]'::jsonb;
end;
$$;

-- Who and what used a meter in the current window of its quota period:
-- [{ actor, source, quantity }], largest first. [] without options.history.
create or replace function "better_supabase"."usage_breakdown" (
  tenant uuid,
  meter  text
)
  returns jsonb
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
declare
  quota record;
  win record;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', tenant, 'usage.read'), false)) then
    raise exception 'Not allowed to read usage in this tenant' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  select * into quota from "better_supabase"."usage_quota"(tenant, meter);
  select * into win from "better_supabase"."usage_window"(tenant, coalesce(quota.period, 'month'));
  return '[]'::jsonb;
end;
$$;

-- Deletes up to batch history rows older than older_than; returns how many.
create or replace function "better_supabase"."purge_usage_history" (
  older_than interval default '400 days',
  batch      integer  default 10000
)
  returns integer
  language plpgsql
  security definer
  set search_path = ''
  as $$
begin
  return 0;
end;
$$;

-- Deletes up to batch idempotency keys older than older_than; returns how
-- many. A retry with a purged key counts again, so keep them longer than
-- any client retries.
create or replace function "better_supabase"."purge_usage_events" (
  older_than interval default '30 days',
  batch      integer  default 10000
)
  returns integer
  language sql
  security definer
  set search_path = ''
  as $$
  with gone as (
    delete from "better_supabase"."usage_events" x
    where (x."tenant_id", x."meter", x."idempotency_key") in (
      select e."tenant_id", e."meter", e."idempotency_key" from "better_supabase"."usage_events" e
      where e."recorded_at" < now() - coalesce(older_than, '30 days')
      order by e."recorded_at" limit coalesce(batch, 10000)
    )
    returning 1
  )
  select count(*)::integer from gone
$$;

-- Durable metering leases: start records a positive cap and expiry without
-- charging or reserving quota; settle or the expiry sweep records once via
-- record_usage.
create table "better_supabase"."usage_leases" (
  "id"               uuid        primary key default gen_random_uuid(),
  "tenant_id"        uuid        not null,
  "meter"            text        not null constraint bsb_usage_leases_meter_check
    check ("meter" ~ '^[a-z][a-z0-9_.:-]{0,63}$'),
  "idempotency_key"  text        not null constraint bsb_usage_leases_idempotency_key_check
    check (length("idempotency_key") >= 1 and length("idempotency_key") <= 255),
  "cap_quantity"     bigint      not null constraint bsb_usage_leases_cap_quantity_check
    check ("cap_quantity" > 0),
  "status"           text        not null default 'open' constraint bsb_usage_leases_status_check
    check ("status" in ('open', 'settled', 'expired')),
  "settled_quantity" bigint      constraint bsb_usage_leases_settled_quantity_check
    check ("settled_quantity" is null or "settled_quantity" >= 0),
  "started_at"       timestamptz not null default now(),
  "expires_at"       timestamptz not null constraint bsb_usage_leases_check
    check ("expires_at" > "started_at"),
  "settled_at"       timestamptz,
  "source"           text,
  "metadata"         jsonb       not null default '{}'::jsonb
    constraint bsb_usage_leases_metadata_check check (jsonb_typeof("metadata") = 'object'),
  "actor_id"         uuid        references auth.users (id) on delete set null,
  unique ("tenant_id", "meter", "idempotency_key")
);

create index usage_leases_open_expires_idx on "better_supabase"."usage_leases" ("expires_at")
  where "status" = 'open';

create index usage_leases_actor_idx on "better_supabase"."usage_leases" ("actor_id")
  where "actor_id" is not null;

alter table "better_supabase"."usage_leases"
  enable row level security;

revoke all on "better_supabase"."usage_leases" from public, anon, authenticated;

grant all on "better_supabase"."usage_leases" to service_role;

-- Opens a durable metering lease for an additive counter meter (service role).
-- Does not charge or reserve quota. Retrying with the same (tenant, meter,
-- idempotency_key) returns the original lease without extending its expiry.
create or replace function "better_supabase"."start_usage_lease" (
  tenant          uuid,
  meter           text,
  cap_quantity    bigint,
  expires_at      timestamptz,
  idempotency_key text,
  source          text        default null,
  metadata        jsonb       default null,
  actor           uuid        default null
)
  returns jsonb
  language plpgsql
  security invoker
  set search_path = ''
  as $$
#variable_conflict use_column
declare
  v_row "better_supabase"."usage_leases"%rowtype;
  v_created boolean := false;
begin
  if not coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') then
    raise exception 'Only the service role may start usage leases' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  if cap_quantity is null or cap_quantity <= 0 then
    raise exception 'cap_quantity must be greater than zero' using errcode = '22023', hint = 'USAGE_LEASE_CAP';
  end if;
  if expires_at is null or expires_at <= now() then
    raise exception 'expires_at must be in the future' using errcode = '22023', hint = 'USAGE_LEASE_EXPIRY';
  end if;
  if idempotency_key is null or length(btrim(idempotency_key)) = 0 or length(idempotency_key) > 255 then
    raise exception 'idempotency_key must be between 1 and 255 characters' using errcode = '22023', hint = 'USAGE_LEASE_KEY';
  end if;
  if coalesce("better_supabase"."usage_meters"() -> meter ->> 'kind', 'counter') <> 'counter' then
    raise exception 'Usage leases apply only to additive counter meters' using errcode = '22023', hint = 'USAGE_LEASE_METER_KIND';
  end if;
  insert into "better_supabase"."usage_leases" ("tenant_id", "meter", "idempotency_key", "cap_quantity", "expires_at", "source", "metadata", "actor_id")
  values (tenant, meter, idempotency_key, cap_quantity, expires_at, source, coalesce(metadata, '{}'::jsonb), actor)
  on conflict ("tenant_id", "meter", "idempotency_key") do nothing
  returning * into v_row;
  if found then
    v_created := true;
  else
    select * into v_row from "better_supabase"."usage_leases" x
    where x."tenant_id" = start_usage_lease.tenant
      and x."meter" = start_usage_lease.meter
      and x."idempotency_key" = start_usage_lease.idempotency_key;
  end if;
  return jsonb_build_object(
    'id', v_row."id",
    'organization_id', v_row."tenant_id",
    'meter', v_row."meter",
    'idempotency_key', v_row."idempotency_key",
    'cap_quantity', v_row."cap_quantity",
    'status', v_row."status",
    'settled_quantity', v_row."settled_quantity",
    'started_at', v_row."started_at",
    'expires_at', v_row."expires_at",
    'settled_at', v_row."settled_at",
    'created', v_created
  );
end;
$$;

-- Settles an open usage lease in one transaction (service role). Locks the
-- lease first, then checks database time: before expires_at it records
-- actual_quantity (0..cap_quantity); at or after expires_at it records
-- cap_quantity even if the sweep has not run. Replays return the stored outcome.
create or replace function "better_supabase"."settle_usage_lease" (
  lease_id        uuid,
  actual_quantity bigint default null
)
  returns jsonb
  language plpgsql
  security invoker
  set search_path = ''
  as $$
#variable_conflict use_column
declare
  v_row "better_supabase"."usage_leases"%rowtype;
  v_now timestamptz;
  v_charge bigint;
  v_status text;
  v_recorded jsonb;
begin
  if not coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') then
    raise exception 'Only the service role may settle usage leases' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  select * into v_row from "better_supabase"."usage_leases" x where x."id" = settle_usage_lease.lease_id for update;
  if not found then
    raise exception 'Usage lease not found' using errcode = 'P0002', hint = 'USAGE_LEASE_NOT_FOUND';
  end if;
  if v_row."status" <> 'open' then
    return jsonb_build_object(
      'id', v_row."id",
      'organization_id', v_row."tenant_id",
      'meter', v_row."meter",
      'idempotency_key', v_row."idempotency_key",
      'cap_quantity', v_row."cap_quantity",
      'status', v_row."status",
      'settled_quantity', v_row."settled_quantity",
      'started_at', v_row."started_at",
      'expires_at', v_row."expires_at",
      'settled_at', v_row."settled_at",
      'settled', false
    );
  end if;
  v_now := now();
  if v_now >= v_row."expires_at" then
    v_charge := v_row."cap_quantity";
    v_status := 'expired';
  else
    if settle_usage_lease.actual_quantity is null or settle_usage_lease.actual_quantity < 0 or settle_usage_lease.actual_quantity > v_row."cap_quantity" then
      raise exception 'actual_quantity must be between 0 and cap_quantity' using errcode = '22023', hint = 'USAGE_LEASE_QUANTITY';
    end if;
    v_charge := settle_usage_lease.actual_quantity;
    v_status := 'settled';
  end if;
  v_recorded := "better_supabase"."record_usage"(
    v_row."tenant_id",
    v_row."meter",
    v_charge,
    'lease:' || v_row."id"::text,
    v_row."source",
    v_row."metadata" || jsonb_build_object('lease_id', v_row."id", 'lease_status', v_status),
    v_row."actor_id"
  );
  update "better_supabase"."usage_leases" x set
    "status" = v_status,
    "settled_quantity" = v_charge,
    "settled_at" = v_now
  where x."id" = v_row."id"
  returning * into v_row;
  return jsonb_build_object(
    'id', v_row."id",
    'organization_id', v_row."tenant_id",
    'meter', v_row."meter",
    'idempotency_key', v_row."idempotency_key",
    'cap_quantity', v_row."cap_quantity",
    'status', v_row."status",
    'settled_quantity', v_row."settled_quantity",
    'started_at', v_row."started_at",
    'expires_at', v_row."expires_at",
    'settled_at', v_row."settled_at",
    'settled', true,
    'recorded', (v_recorded ->> 'recorded')::boolean,
    'used', v_recorded -> 'used',
    'today', v_recorded -> 'today'
  );
end;
$$;

-- Settles up to batch expired open leases at their cap_quantity (service role).
create or replace function "better_supabase"."sweep_expired_usage_leases" (
  batch integer default 500
)
  returns integer
  language plpgsql
  security invoker
  set search_path = ''
  as $$
#variable_conflict use_column
declare
  v_id uuid;
  v_count integer := 0;
begin
  if not coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') then
    raise exception 'Only the service role may sweep usage leases' using errcode = '42501', hint = 'USAGE_FORBIDDEN';
  end if;
  for v_id in
    select x."id"
    from "better_supabase"."usage_leases" x
    where x."status" = 'open' and x."expires_at" <= now()
    order by x."expires_at"
    limit least(greatest(coalesce(sweep_expired_usage_leases.batch, 500), 1), 5000)
    for update skip locked
  loop
    perform "better_supabase"."settle_usage_lease"(v_id, null);
    v_count := v_count + 1;
  end loop;
  return v_count;
end;
$$;

revoke execute
  on function "better_supabase"."usage_history"(uuid, text, integer, bigint)
  from public, anon;

revoke execute on function "better_supabase"."usage_breakdown"(uuid, text) from public, anon;

revoke execute
  on function "better_supabase"."purge_usage_history"(interval, integer)
  from public, anon, authenticated;

grant execute
  on function "better_supabase"."usage_history"(uuid, text, integer, bigint)
  to authenticated, service_role;

grant execute
  on function "better_supabase"."usage_breakdown"(uuid, text)
  to authenticated, service_role;

grant execute on function "better_supabase"."purge_usage_history"(interval, integer) to service_role;

revoke execute
  on function "better_supabase"."purge_usage_events"(interval, integer)
  from public, anon, authenticated;

grant execute on function "better_supabase"."purge_usage_events"(interval, integer) to service_role;

revoke execute
  on function "better_supabase"."usage_window"(uuid, text)
  from public, anon, authenticated;

revoke execute on function "better_supabase"."usage_meters"() from public;

grant execute on function "better_supabase"."usage_window"(uuid, text) to service_role;

revoke execute
  on function "better_supabase"."usage_window_start"(uuid, text, date)
  from public, anon, authenticated;

grant execute on function "better_supabase"."usage_window_start"(uuid, text, date) to service_role;

grant execute on function "better_supabase"."usage_meters"() to anon, authenticated, service_role;

revoke execute
  on function "better_supabase"."usage_quota"(uuid, text)
  from public, anon, authenticated;

revoke execute
  on function "better_supabase"."usage_used"(uuid, text, text)
  from public, anon, authenticated;

revoke execute on function "better_supabase"."usage_status"(uuid, text) from public, anon;

revoke execute on function "better_supabase"."usage_remaining"(uuid, text) from public, anon;

revoke execute on function "better_supabase"."usage_overview"(uuid) from public, anon;

grant execute on function "better_supabase"."usage_overview"(uuid) to authenticated, service_role;

revoke execute on function "better_supabase"."within_quota"(uuid, text, bigint) from public, anon;

revoke execute
  on function "better_supabase"."record_usage"(uuid, text, numeric, text, text, jsonb, uuid)
  from public, anon;

revoke execute
  on function "better_supabase"."consume_quota"(uuid, text, numeric, text, text, jsonb, uuid)
  from public, anon;

revoke execute
  on function "better_supabase"."record_usage_batch"(uuid, jsonb, text, boolean, text, jsonb, uuid)
  from public, anon;

grant execute
  on function "better_supabase"."record_usage_batch"(uuid, jsonb, text, boolean, text, jsonb, uuid)
  to authenticated, service_role;

revoke execute
  on function "better_supabase"."unreported_usage"(integer, text[], uuid[])
  from public, anon, authenticated;

revoke execute
  on function "better_supabase"."mark_usage_reported"(uuid, text, date, numeric)
  from public, anon, authenticated;

grant execute on function "better_supabase"."usage_quota"(uuid, text) to service_role;

revoke execute
  on function "better_supabase"."usage_quotas_for"(uuid[], text[])
  from public, anon, authenticated;

grant execute on function "better_supabase"."usage_quotas_for"(uuid[], text[]) to service_role;

revoke execute
  on function "better_supabase"."set_usage_quota"(uuid, text, text, numeric, text)
  from public, anon, authenticated;

revoke execute
  on function "better_supabase"."delete_usage_quota"(uuid, text, text)
  from public, anon, authenticated;

grant execute
  on function "better_supabase"."set_usage_quota"(uuid, text, text, numeric, text)
  to service_role;

grant execute on function "better_supabase"."delete_usage_quota"(uuid, text, text) to service_role;

grant execute on function "better_supabase"."usage_used"(uuid, text, text) to service_role;

grant execute
  on function "better_supabase"."usage_status"(uuid, text)
  to authenticated, service_role;

grant execute
  on function "better_supabase"."usage_remaining"(uuid, text)
  to authenticated, service_role;

grant execute
  on function "better_supabase"."within_quota"(uuid, text, bigint)
  to authenticated, service_role;

grant execute
  on function "better_supabase"."record_usage"(uuid, text, numeric, text, text, jsonb, uuid)
  to authenticated, service_role;

grant execute
  on function "better_supabase"."consume_quota"(uuid, text, numeric, text, text, jsonb, uuid)
  to authenticated, service_role;

grant execute
  on function "better_supabase"."unreported_usage"(integer, text[], uuid[])
  to service_role;

grant execute
  on function "better_supabase"."mark_usage_reported"(uuid, text, date, numeric)
  to service_role;

revoke execute
  on function "better_supabase"."reportable_usage"(integer, text[], uuid[], integer)
  from public, anon, authenticated;

grant execute
  on function "better_supabase"."reportable_usage"(integer, text[], uuid[], integer)
  to service_role;

revoke execute
  on function "better_supabase"."unreported_usage_scope"(integer)
  from public, anon, authenticated;

grant execute on function "better_supabase"."unreported_usage_scope"(integer) to service_role;

revoke execute
  on function "better_supabase"."mark_usage_reported_batch"(jsonb)
  from public, anon, authenticated;

grant execute on function "better_supabase"."mark_usage_reported_batch"(jsonb) to service_role;

revoke execute
  on function
    "better_supabase"."start_usage_lease"(uuid, text, bigint, timestamptz, text, text, jsonb, uuid)
  from public, anon, authenticated;

grant execute
  on function
    "better_supabase"."start_usage_lease"(uuid, text, bigint, timestamptz, text, text, jsonb, uuid)
  to service_role;

revoke execute
  on function "better_supabase"."settle_usage_lease"(uuid, bigint)
  from public, anon, authenticated;

grant execute on function "better_supabase"."settle_usage_lease"(uuid, bigint) to service_role;

revoke execute
  on function "better_supabase"."sweep_expired_usage_leases"(integer)
  from public, anon, authenticated;

grant execute on function "better_supabase"."sweep_expired_usage_leases"(integer) to service_role;

-- The usage_lease status moves only along its declared transitions (ADR 1434),
-- whichever function or statement changes it.
create or replace function "better_supabase"."guard_usage_lease_status"()
  returns trigger
  language plpgsql
  security invoker
  set search_path = ''
  as $$
declare
  v_from text;
  v_to text;
  v_move text;
begin
  v_from := old."status"::text;
  v_to := new."status"::text;
  v_move := (case v_from || '>' || v_to when 'open>settled' then 'settle' when 'open>expired' then 'expire' end);
  -- An import may set a status the machine has no move for.
  if better_supabase.import_run() is not null then
    return null;
  end if;
  if v_move is null then
    raise exception 'the usage lease can''t move from % to %', v_from, v_to using errcode = '22023', hint = 'STATE_TRANSITION_INVALID';
  end if;
  if current_user::text in ('anon', 'authenticated') and not coalesce(false, false) then
    raise exception 'the caller may not make that status change' using errcode = '42501', hint = 'STATE_TRANSITION_FORBIDDEN';
  end if;
  return null;
end;
$$;

revoke execute
  on function "better_supabase"."guard_usage_lease_status"()
  from public, anon, authenticated;

create trigger "bsb_usage_lease_status_guard"
  after update on "better_supabase"."usage_leases"
  for each row
  when (old."status" is distinct from new."status")
  execute function "better_supabase"."guard_usage_lease_status"();

-- Tenant isolation (ADR 0099): permissive policies combine with or, so one
-- the app adds would widen the block's. These restrictive policies keep each
-- table to the caller's organizations and what the block's policies grant.
create policy bsb_tenant_scope_select on "better_supabase"."usage_counters"
  as restrictive
  for select
  to public
  using (
    "tenant_id" = any(array(select better_supabase.member_organization_ids()))
    or ("tenant_id" = any(array(select better_supabase.tenant_ids_with('usage.read'))))
  );

create policy bsb_tenant_scope_insert on "better_supabase"."usage_counters"
  as restrictive
  for insert
  to public
  with check ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_update on "better_supabase"."usage_counters"
  as restrictive
  for update
  to public
  using ("tenant_id" = any(array(select better_supabase.member_organization_ids())))
  with check ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_delete on "better_supabase"."usage_counters"
  as restrictive
  for delete
  to public
  using ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_select on "better_supabase"."usage_quotas"
  as restrictive
  for select
  to public
  using (
    "tenant_id" = any(array(select better_supabase.member_organization_ids()))
    or
      ("tenant_id" is null or "tenant_id" = any(array(select
      better_supabase.tenant_ids_with('usage.read'))))
  );

create policy bsb_tenant_scope_insert on "better_supabase"."usage_quotas"
  as restrictive
  for insert
  to public
  with check ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_update on "better_supabase"."usage_quotas"
  as restrictive
  for update
  to public
  using ("tenant_id" = any(array(select better_supabase.member_organization_ids())))
  with check ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_delete on "better_supabase"."usage_quotas"
  as restrictive
  for delete
  to public
  using ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create trigger bsb_updated_at
  before update on "better_supabase"."usage_counters"
  for each row
  execute function better_supabase.set_updated_at('updated_at');
