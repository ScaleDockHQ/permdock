set local check_function_bodies = off;

-- Durable metering leases (usage block v9 -> v10)
create table "better_supabase"."usage_leases" (
  "id" uuid primary key default gen_random_uuid(),
  "tenant_id" uuid not null,
  "meter" text not null constraint bsb_usage_leases_meter_check check ("meter" ~ '^[a-z][a-z0-9_.:-]{0,63}$'),
  "idempotency_key" text not null constraint bsb_usage_leases_idempotency_key_check check (length("idempotency_key") >= 1 and length("idempotency_key") <= 255),
  "cap_quantity" bigint not null constraint bsb_usage_leases_cap_quantity_check check ("cap_quantity" > 0),
  "status" text not null default 'open' constraint bsb_usage_leases_status_check check ("status" in ('open', 'settled', 'expired')),
  "settled_quantity" bigint constraint bsb_usage_leases_settled_quantity_check check ("settled_quantity" is null or "settled_quantity" >= 0),
  "started_at" timestamptz not null default now(),
  "expires_at" timestamptz not null constraint bsb_usage_leases_check check ("expires_at" > "started_at"),
  "settled_at" timestamptz,
  "source" text,
  "metadata" jsonb not null default '{}'::jsonb constraint bsb_usage_leases_metadata_check check (jsonb_typeof("metadata") = 'object'),
  "actor_id" uuid references auth.users (id) on delete set null,
  unique ("tenant_id", "meter", "idempotency_key")
);
create index usage_leases_open_expires_idx on "better_supabase"."usage_leases" ("expires_at") where "status" = 'open';
create index usage_leases_actor_idx on "better_supabase"."usage_leases" ("actor_id") where "actor_id" is not null;
alter table "better_supabase"."usage_leases" enable row level security;
revoke all on "better_supabase"."usage_leases" from public, anon, authenticated;
grant all on "better_supabase"."usage_leases" to service_role;

create or replace function "better_supabase"."start_usage_lease"(
  tenant uuid,
  meter text,
  cap_quantity bigint,
  expires_at timestamptz,
  idempotency_key text,
  source text default null,
  metadata jsonb default null,
  actor uuid default null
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

create or replace function "better_supabase"."settle_usage_lease"(
  lease_id uuid,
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

create or replace function "better_supabase"."sweep_expired_usage_leases"(batch integer default 500)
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

revoke execute on function "better_supabase"."start_usage_lease"(uuid, text, bigint, timestamptz, text, text, jsonb, uuid) from public, anon, authenticated;
grant execute on function "better_supabase"."start_usage_lease"(uuid, text, bigint, timestamptz, text, text, jsonb, uuid) to service_role;
revoke execute on function "better_supabase"."settle_usage_lease"(uuid, bigint) from public, anon, authenticated;
grant execute on function "better_supabase"."settle_usage_lease"(uuid, bigint) to service_role;
revoke execute on function "better_supabase"."sweep_expired_usage_leases"(integer) from public, anon, authenticated;
grant execute on function "better_supabase"."sweep_expired_usage_leases"(integer) to service_role;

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
revoke execute on function "better_supabase"."guard_usage_lease_status"() from public, anon, authenticated;
create trigger "bsb_usage_lease_status_guard" after update on "better_supabase"."usage_leases"
for each row when (old."status" is distinct from new."status")
execute function "better_supabase"."guard_usage_lease_status"();

-- Block approval policy helper (approvals block)
create or replace function "better_supabase"."approval_block_policy"(tenant uuid, subject_type text, action text, subject jsonb, own jsonb, include_own boolean default true)
returns jsonb
language plpgsql
stable
security invoker
set search_path = ''
as $$
declare
  v_tenant jsonb := "better_supabase"."approval_effective_policy"(approval_block_policy.tenant, approval_block_policy.subject_type, approval_block_policy.action, coalesce(approval_block_policy.subject, '{}'::jsonb));
  v_own_steps jsonb;
  v_tenant_steps jsonb;
  v_level integer;
  v_extra jsonb := '{}'::jsonb;
begin
  if approval_block_policy.own ? 'managerOf' then
    v_extra := v_extra || jsonb_build_object('managerOf', approval_block_policy.own -> 'managerOf');
  end if;
  if approval_block_policy.own ? 'excludedUserIds' then
    v_extra := v_extra || jsonb_build_object('excludedUserIds', approval_block_policy.own -> 'excludedUserIds');
  end if;
  if not approval_block_policy.include_own then
    if v_tenant is null or not (coalesce(v_tenant ->> 'mode', 'authorize') = 'confirm' or jsonb_array_length(coalesce(v_tenant -> 'steps', '[]'::jsonb)) > 0) then
      return null;
    end if;
    return v_tenant || v_extra;
  end if;
  if v_tenant is null then
    return approval_block_policy.own;
  end if;
  v_own_steps := coalesce(approval_block_policy.own -> 'steps', '[]'::jsonb);
  v_tenant_steps := coalesce(v_tenant -> 'steps', '[]'::jsonb);
  v_level := greatest(
    case when coalesce(approval_block_policy.own ->> 'mode', 'authorize') = 'authorize' and jsonb_array_length(v_own_steps) > 0 then 2 when coalesce(approval_block_policy.own ->> 'mode', 'authorize') = 'confirm' then 1 else 0 end,
    case when coalesce(v_tenant ->> 'mode', 'authorize') = 'authorize' and jsonb_array_length(v_tenant_steps) > 0 then 2 when coalesce(v_tenant ->> 'mode', 'authorize') = 'confirm' then 1 else 0 end
  );
  return v_tenant || approval_block_policy.own || jsonb_build_object(
    'steps', v_own_steps || v_tenant_steps,
    'selfApproval', coalesce((approval_block_policy.own ->> 'selfApproval')::boolean, false) and coalesce((v_tenant ->> 'selfApproval')::boolean, false),
    'expiresIn', least((approval_block_policy.own ->> 'expiresIn')::interval, (v_tenant ->> 'expiresIn')::interval)::text,
    'mode', case when v_level = 1 then 'confirm' else 'authorize' end
  );
end;
$$;
revoke execute on function "better_supabase"."approval_block_policy"(uuid, text, text, jsonb, jsonb, boolean) from public, anon, authenticated;

-- Housekeeping maintenance_jobs view (adds sweep_expired_usage_leases)
create or replace view "better_supabase"."maintenance_jobs" with (security_invoker = true) as
  select j.job, j.fn as function, j.every_interval as every,
  s."last_run_at" as last_run_at, s."last_status" as last_status, s."last_error" as last_error,
  coalesce(s."runs", 0) as runs,
  (s."last_run_at" is null or s."last_run_at" + j.every_interval <= now()) as due
from (values
    ('expire_approvals', '"better_supabase"."expire_approvals"', interval '15 minutes'),
    ('expire_support_sessions', '"better_supabase"."expire_support_sessions"', interval '5 minutes'),
    ('prune_auth_tables', 'better_supabase.prune_auth_tables', interval '1 hour'),
    ('purge_cron_run_details', 'better_supabase.purge_cron_run_details', interval '1 hour'),
    ('purge_usage_events', '"better_supabase"."purge_usage_events"', interval '1 day'),
    ('send_approval_digest', '"better_supabase"."send_approval_digest"', interval '1 day'),
    ('sweep_expired_usage_leases', '"better_supabase"."sweep_expired_usage_leases"', interval '5 minutes')
  ) j (job, fn, every_interval)
left join "better_supabase"."maintenance_state" s on s."job" = j.job;

