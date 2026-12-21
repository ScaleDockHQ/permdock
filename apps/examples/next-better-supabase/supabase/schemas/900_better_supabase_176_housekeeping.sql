-- better-supabase module: housekeeping
-- @bsb-block housekeeping@2 managed
-- @bsb-hash sha256:a1cb85bb18a22fd8906f06ac6cb2bedb7dc5e819a8261bb678c235b0f0ca34c7
-- One dispatcher for the recurring cleanups the installed blocks contribute (purges, expiries), plus its own purge of pg_cron's run log and of revoked refresh tokens and ended sessions in Auth: maintenance() runs each due job and records its outcome, and maintenance_schedule() registers it with pg_cron.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

-- One row per job the dispatcher ran: when, with what result, and how often.
create table "better_supabase"."maintenance_state" (
  "job"         text        primary key,
  "last_run_at" timestamptz,
  "last_status" text        constraint bsb_maintenance_state_last_status_check
    check ("last_status" in ('ok', 'error')),
  "last_result" jsonb,
  "last_error"  text,
  "runs"        bigint      not null default 0
);

alter table "better_supabase"."maintenance_state"
  enable row level security;

revoke all on "better_supabase"."maintenance_state" from public, anon, authenticated;

grant all on "better_supabase"."maintenance_state" to service_role;

-- The jobs the installed blocks contribute, with when each last ran and
-- whether it is due. Rendered from the blocks' `housekeeping` contributions.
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

revoke all on "better_supabase"."maintenance_jobs" from public, anon, authenticated;

grant select on "better_supabase"."maintenance_jobs" to service_role;

-- Runs every due job (or the one named, whether due or not, when job_name is set;
-- force_run runs due-or-not jobs) and records each outcome. One failing job never
-- stops the rest. Returns [{ job, status, result | error }]. Overlapping calls
-- skip: the second returns an empty list.
create or replace function "better_supabase"."maintenance" (
  job_name  text    default null,
  force_run boolean default false
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
declare
  v_job record;
  v_result jsonb;
  v_out jsonb := '[]'::jsonb;
begin
  if not pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtext('better_supabase.maintenance')) then
    return v_out;
  end if;
  for v_job in
    select j.job, j.function from "better_supabase"."maintenance_jobs" j
    where (maintenance.job_name is null and (maintenance.force_run or j.due)) or j.job = maintenance.job_name
    order by j.job
  loop
    begin
      execute pg_catalog.format('select pg_catalog.to_jsonb(%s())', v_job.function) into v_result;
      insert into "better_supabase"."maintenance_state" ("job", "last_run_at", "last_status", "last_result", "last_error", "runs")
      values (v_job.job, now(), 'ok', v_result, null, 1)
      on conflict ("job") do update set "last_run_at" = now(), "last_status" = 'ok',
        "last_result" = excluded."last_result", "last_error" = null, "runs" = "better_supabase"."maintenance_state"."runs" + 1;
      v_out := v_out || pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object('job', v_job.job, 'status', 'ok', 'result', v_result));
    exception when others then
      insert into "better_supabase"."maintenance_state" ("job", "last_run_at", "last_status", "last_result", "last_error", "runs")
      values (v_job.job, now(), 'error', null, sqlerrm, 1)
      on conflict ("job") do update set "last_run_at" = now(), "last_status" = 'error',
        "last_result" = null, "last_error" = excluded."last_error", "runs" = "better_supabase"."maintenance_state"."runs" + 1;
      v_out := v_out || pg_catalog.jsonb_build_array(pg_catalog.jsonb_build_object('job', v_job.job, 'status', 'error', 'error', sqlerrm));
    end;
  end loop;
  return v_out;
end;
$$;

-- Registers one pg_cron job that calls maintenance(), and returns 'pg_cron',
-- or returns 'none' when pg_cron isn't installed so the app can call
-- maintenance() from its own scheduler (a cron route, the queue worker).
create or replace function "better_supabase"."maintenance_schedule" (
  cron_schedule text default '*/5 * * * *'
)
  returns text
  language plpgsql
  security definer
  set search_path = ''
  as $$
declare
  v_schedule regprocedure := pg_catalog.to_regprocedure('cron.schedule(text, text, text)');
begin
  if v_schedule is null then
    return 'none';
  end if;
  execute pg_catalog.format('select cron.schedule(%L, %L, %L)', 'better-supabase-maintenance', maintenance_schedule.cron_schedule, 'select "better_supabase"."maintenance"()');
  return 'pg_cron';
end;
$$;

-- Which scheduler runs maintenance(): 'pg_cron' when the job is registered,
-- else 'none'. A 'none' answer with due jobs means nothing is running them.
create or replace function "better_supabase"."maintenance_scheduler"()
  returns text
  language plpgsql
  security definer
  set search_path = ''
  as $$
declare
  v_jobs regclass := pg_catalog.to_regclass('cron.job');
  v_found boolean := false;
begin
  if v_jobs is not null then
    execute pg_catalog.format('select exists (select 1 from %s where jobname = ''better-supabase-maintenance'')', v_jobs) into v_found;
  end if;
  return case when v_found then 'pg_cron' else 'none' end;
end;
$$;

-- Deletes up to batch pg_cron run log rows that ended before older_than, and
-- returns how many. Returns 0 when pg_cron isn't installed. Security invoker:
-- maintenance(), which is security definer, runs it with the owner's rights.
create or replace function better_supabase.purge_cron_run_details (
  older_than interval default '7 days',
  batch      integer  default 10000
)
  returns integer
  language plpgsql
  security invoker
  set search_path = ''
  as $$
declare
  v_details regclass := pg_catalog.to_regclass('cron.job_run_details');
  v_purged integer := 0;
begin
  if v_details is null then
    return 0;
  end if;
  execute pg_catalog.format(
    'with purged as (delete from %1$s where runid in (select d.runid from %1$s d where d.end_time < now() - $1 order by d.runid limit $2) returning 1) select count(*)::integer from purged',
    v_details
  ) into v_purged using purge_cron_run_details.older_than, greatest(purge_cron_run_details.batch, 1);
  return v_purged;
end;
$$;

-- Prunes what Auth leaves behind, up to batch rows per table, and returns the
-- counts: refresh tokens revoked (rotated) longer than refresh_tokens_older_than
-- ago, sessions whose time box (not_after) ended longer than sessions_older_than
-- ago, and, only when audit_log_older_than is set, Auth's audit log entries
-- older than that. Its default comes from the authAuditLogRetention option and
-- is what the hourly job uses; null keeps the audit log. A live session and
-- its current refresh token are never touched. Auth keeps no retention for these tables (supabase/auth#2999 for
-- the audit log); remove a branch once Auth prunes that table itself.
-- Security invoker, like purge_cron_run_details. Self-hosted Auth
-- with GOTRUE_DB_CLEANUP_ENABLED does the first two itself; running both is
-- harmless.
create or replace function better_supabase.prune_auth_tables (
  refresh_tokens_older_than interval default '1 day',
  sessions_older_than       interval default '3 days',
  audit_log_older_than      interval default null,
  batch                     integer  default 10000
)
  returns jsonb
  language plpgsql
  security invoker
  set search_path = ''
  as $$
declare
  v_batch integer := greatest(prune_auth_tables.batch, 1);
  v_tokens integer := 0;
  v_sessions integer := 0;
  v_audit integer := 0;
begin
  if pg_catalog.to_regclass('auth.refresh_tokens') is not null then
    with pruned as (
      delete from auth.refresh_tokens t
      where t.id in (
        select r.id from auth.refresh_tokens r
        where r.revoked and r.updated_at < now() - prune_auth_tables.refresh_tokens_older_than
        limit v_batch
      )
      returning 1
    )
    select count(*)::integer into v_tokens from pruned;
  end if;
  if pg_catalog.to_regclass('auth.sessions') is not null then
    with pruned as (
      delete from auth.sessions s
      where s.id in (
        select e.id from auth.sessions e
        where e.not_after < now() - prune_auth_tables.sessions_older_than
        limit v_batch
      )
      returning 1
    )
    select count(*)::integer into v_sessions from pruned;
  end if;
  if prune_auth_tables.audit_log_older_than is not null
    and pg_catalog.to_regclass('auth.audit_log_entries') is not null then
    with pruned as (
      delete from auth.audit_log_entries a
      where a.id in (
        select l.id from auth.audit_log_entries l
        where l.created_at < now() - prune_auth_tables.audit_log_older_than
        limit v_batch
      )
      returning 1
    )
    select count(*)::integer into v_audit from pruned;
  end if;
  return pg_catalog.jsonb_build_object(
    'refreshTokens', v_tokens,
    'sessions', v_sessions,
    'auditLogEntries', v_audit
  );
end;
$$;

revoke execute
  on function better_supabase.purge_cron_run_details(interval, integer)
  from public, anon, authenticated;

grant execute on function better_supabase.purge_cron_run_details(interval, integer) to service_role;

revoke execute
  on function better_supabase.prune_auth_tables(interval, interval, interval, integer)
  from public, anon, authenticated;

grant execute
  on function better_supabase.prune_auth_tables(interval, interval, interval, integer)
  to service_role;

revoke execute
  on function better_supabase.maintenance(text, boolean)
  from public, anon, authenticated;

grant execute on function better_supabase.maintenance(text, boolean) to service_role;

revoke execute
  on function better_supabase.maintenance_schedule(text)
  from public, anon, authenticated;

grant execute on function better_supabase.maintenance_schedule(text) to service_role;

revoke execute on function better_supabase.maintenance_scheduler() from public, anon, authenticated;

grant execute on function better_supabase.maintenance_scheduler() to service_role;
