-- better-supabase module: impersonation
-- @bsb-block impersonation@4 managed
-- @bsb-hash sha256:4b7efc68d8fa6820993edce3cd9ce35782d4da965c62b7f76f63d5ad38cc2879
-- Lets platform staff view the app as a user: time-limited, read-only by default, gated by is_platform() and a second admin's approval, recorded in the audit log, with the target's claims built by your access token hook.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

create table "better_supabase"."support_sessions" (
  "id"         uuid        primary key default gen_random_uuid(),
  -- Sessions outlive a deleted user, so the record of who viewed whom stays.
  "admin_id" uuid references auth.users (id) on delete set null,
  "target_id"  uuid        references auth.users (id) on delete set null,
  "reason"     text        not null,
  "tenant_id"  uuid,
  "read_only"  boolean     not null default true,
  "started_at" timestamptz not null default now(),
  "expires_at" timestamptz not null,
  "ended_at"   timestamptz,
  "ended_by"   text        constraint bsb_support_sessions_ended_by_check
    check ("ended_by" in ('admin', 'expired', 'revoked', 'grant_revoked')),
  -- App data, such as a ticket id.
  "metadata" jsonb not null default '{}',
  "kind"       text        not null default 'support',
  -- True when organization_id constrains the session, not just labels it.
  "tenant_scoped" boolean not null default false,
  -- Why the session was allowed, for example partners/<id>. Ending that grant ends the session.
  "grant_ref" text,
  constraint bsb_support_sessions_check check ("admin_id" <> "target_id"),
  constraint bsb_support_sessions_check1 check ("expires_at" > "started_at")
);

create index support_sessions_admin_idx
  on "better_supabase"."support_sessions" ("admin_id", "started_at" desc);

create index support_sessions_target_idx
  on "better_supabase"."support_sessions" ("target_id", "started_at" desc);

create unique index support_sessions_one_active_idx
  on "better_supabase"."support_sessions" ("admin_id")
  where "ended_at" is null;

create index support_sessions_grant_idx on "better_supabase"."support_sessions" ("grant_ref")
  where "ended_at" is null;

alter table "better_supabase"."support_sessions"
  enable row level security;

revoke all on "better_supabase"."support_sessions" from public, anon, authenticated;

grant select, delete on "better_supabase"."support_sessions" to service_role;

-- Platform staff read every session.
create policy bsb_support_read on "better_supabase"."support_sessions"
  for select
  to authenticated
  using ((select "better_supabase"."is_platform"('impersonation.read')));

grant select on "better_supabase"."support_sessions" to authenticated;

-- A support session waits for a second admin: the requester asks here, and
-- another admin approves. Rows are written only through the functions below.
create table "better_supabase"."support_requests" (
  "id"           uuid        primary key default gen_random_uuid(),
  "admin_id"     uuid        not null references auth.users (id) on delete cascade,
  "target_id"    uuid        not null references auth.users (id) on delete cascade,
  "reason"       text        not null,
  "tenant_id"    uuid,
  "read_only"    boolean     not null default true,
  "metadata"     jsonb       not null default '{}',
  "requested_at" timestamptz not null default now(),
  "expires_at"   timestamptz not null,
  "approved_by"  uuid        references auth.users (id) on delete set null,
  "approved_at"  timestamptz,
  -- The session the approval started; an approval starts one session.
  "session_id" uuid,
  constraint bsb_support_requests_check check ("admin_id" <> "target_id"),
  constraint bsb_support_requests_distinct_approver check ("approved_by" <> "admin_id"),
  constraint bsb_support_requests_check1 check (("approved_by" is null) = ("approved_at" is null))
);

create index support_requests_admin_idx
  on "better_supabase"."support_requests" ("admin_id", "target_id", "requested_at" desc);

create index support_requests_target_idx on "better_supabase"."support_requests" ("target_id");

create index support_requests_approved_by_idx
  on "better_supabase"."support_requests" ("approved_by");

alter table "better_supabase"."support_requests"
  enable row level security;

revoke all on "better_supabase"."support_requests" from public, anon, authenticated;

grant select, delete on "better_supabase"."support_requests" to service_role;

-- The requester reads their own requests; platform staff read every one.
create policy bsb_support_requests_read on "better_supabase"."support_requests"
  for select
  to authenticated
  using ("admin_id" = (select auth.uid())
    or (select "better_supabase"."is_platform"('impersonation.read')));

grant select on "better_supabase"."support_requests" to authenticated;

-- The default support authorizer. A configured authorize list is tried after it.
-- It returns one row when the caller may start a platform support session.
create or replace function "better_supabase"."platform_support_authorizer" (
  admin           uuid,
  target          uuid,
  organization_id uuid,
  metadata        jsonb
)
  RETURNS TABLE (
    kind             text,
    read_only_forced boolean,
    max_ttl          interval,
    grant_ref        text
  )
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select 'support'::text, false, null::interval, null::text
  where "better_supabase"."is_platform"('impersonation.start')
$$;

revoke execute
  on function "better_supabase"."platform_support_authorizer"(uuid, uuid, uuid, jsonb)
  from public, anon, authenticated;

grant execute
  on function "better_supabase"."platform_support_authorizer"(uuid, uuid, uuid, jsonb)
  to service_role;

-- Asks for a support session. Another admin approves it with
-- approve_support_request before start_support_session accepts it. The
-- service role passes admin_id, and approved_by for an approval the server's
-- authorization hook already decided. Errors carry a code in the hint:
-- IMPERSONATION_FORBIDDEN, IMPERSONATION_SELF, IMPERSONATION_SELF_APPROVAL,
-- IMPERSONATION_TARGET_MISSING, IMPERSONATION_REASON_REQUIRED or IMPERSONATION_WRITES_DISABLED.
create or replace function "better_supabase"."request_support_session" (
  target      uuid,
  reason      text    default null,
  read_only   boolean default true,
  metadata    jsonb   default '{}',
  tenant      uuid    default null,
  admin_id    uuid    default null,
  approved_by uuid    default null
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_variable
declare
  service boolean := coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin');
  admin uuid;
  new_id uuid;
  requested jsonb;
begin
  if not (permdock.permdock_actor_may_write() and (select better_supabase.support_session_live())) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  if service then
    admin := admin_id;
    if admin is null then
      raise exception 'admin_id is required for the service role' using errcode = '22023', hint = 'IMPERSONATION_FORBIDDEN';
    end if;
  else
    admin := auth.uid();
    if admin is null or (admin_id is not null and admin_id <> admin) or approved_by is not null
      or not "better_supabase"."is_platform"('impersonation.start') then
      raise exception 'Not allowed to ask for a support session' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
    end if;
  end if;
  if target = admin then
    raise exception 'An admin cannot start a support session as themselves' using errcode = '22023', hint = 'IMPERSONATION_SELF';
  end if;
  if approved_by = admin then
    raise exception 'An admin cannot approve their own support session' using errcode = '42501', hint = 'IMPERSONATION_SELF_APPROVAL';
  end if;
  if not exists (select 1 from auth.users u where u.id = target) then
    raise exception 'No user %', target using errcode = 'P0002', hint = 'IMPERSONATION_TARGET_MISSING';
  end if;
  if coalesce(btrim(reason), '') = '' then
    raise exception 'A reason is required' using errcode = '22023', hint = 'IMPERSONATION_REASON_REQUIRED';
  end if;
  if not coalesce(read_only, true) then
    raise exception 'Support sessions are read-only (blocks.impersonation.options.allowWrites)' using errcode = '42501', hint = 'IMPERSONATION_WRITES_DISABLED';
  end if;
  insert into "better_supabase"."support_requests" ("admin_id", "target_id", "reason", "tenant_id", "read_only", "metadata", "expires_at", "approved_by", "approved_at")
  values (admin, target, coalesce(btrim(reason), ''), tenant, coalesce(read_only, true), coalesce(metadata, '{}'),
    now() + '1 hour'::interval, approved_by, case when approved_by is null then null else now() end)
  returning "id" into new_id;
  if tenant is not null and approved_by is null then
    perform "better_supabase"."open_approval"(
      tenant, 'support_request', new_id::text, 'start', jsonb_build_object('steps', '[{"approvers": {}, "required": 1}]'::jsonb, 'selfApproval', false, 'expiresIn', '1 hour', 'run', null), coalesce(btrim(reason), ''),
      jsonb_build_object('adminId', admin, 'targetUserId', target, 'readOnly', coalesce(read_only, true))
    );
  end if;
  select jsonb_build_object(
    'id', x."id",
    'admin_id', x."admin_id",
    'target_user_id', x."target_id",
    'reason', x."reason",
    'tenant', x."tenant_id",
    'read_only', x."read_only",
    'metadata', x."metadata",
    'requested_at', x."requested_at",
    'expires_at', x."expires_at",
    'approved_by', x."approved_by",
    'approved_at', x."approved_at",
    'session_id', x."session_id"
  ) into requested from "better_supabase"."support_requests" x where x."id" = new_id;
  return requested;
end;
$$;

-- Approves a waiting request as a second admin. The requester never approves
-- their own request; the service role passes approver_id for an approver the
-- server's approverOf hook already allowed. Approving again as the same
-- approver returns the row. Errors carry a code in the hint:
-- IMPERSONATION_FORBIDDEN, IMPERSONATION_SELF_APPROVAL, IMPERSONATION_REQUEST_MISSING,
-- IMPERSONATION_REQUEST_CLOSED or IMPERSONATION_REQUEST_DECIDED.
create or replace function "better_supabase"."approve_support_request" (
  request_id  uuid,
  approver_id uuid default null
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_variable
declare
  service boolean := coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin');
  approver uuid;
  v_row "better_supabase"."support_requests";
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')) and not (select better_supabase.caller_is_principal()) then
    raise exception 'Only the user may decide this, not an agent or client acting for them' using errcode = '42501', hint = 'ACTOR_APPROVAL_FORBIDDEN';
  end if;
  perform better_supabase.raise_actor_readonly() where not (permdock.permdock_actor_may_write() and (select better_supabase.support_session_live()));
  if service then
    approver := approver_id;
    if approver is null then
      raise exception 'approver_id is required for the service role' using errcode = '22023', hint = 'IMPERSONATION_FORBIDDEN';
    end if;
  else
    approver := auth.uid();
    if approver is null or (approver_id is not null and approver_id <> approver) then
      raise exception 'Not allowed to approve a support session' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
    end if;
  end if;
  select * into v_row from "better_supabase"."support_requests" x where x."id" = request_id for update;
  if not found then
    raise exception 'No support request %', request_id using errcode = 'P0002', hint = 'IMPERSONATION_REQUEST_MISSING';
  end if;
  if v_row."admin_id" = approver then
    raise exception 'An admin cannot approve their own support session' using errcode = '42501', hint = 'IMPERSONATION_SELF_APPROVAL';
  end if;
  if not service and not "better_supabase"."is_platform"('impersonation.start') then
    raise exception 'Not allowed to approve this support session' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
  end if;
  return "better_supabase"."apply_support_approval"(request_id, approver);
end;
$$;

-- Records the approval of a waiting request, once; approve_support_request and the approvals module call it after their own checks.
create or replace function "better_supabase"."apply_support_approval" (
  request_id uuid,
  approver   uuid
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_variable
declare
  v_row "better_supabase"."support_requests";
begin
  select * into v_row from "better_supabase"."support_requests" x where x."id" = request_id for update;
  if not found then
    raise exception 'No support request %', request_id using errcode = 'P0002', hint = 'IMPERSONATION_REQUEST_MISSING';
  end if;
  if approver is null then
    raise exception 'Not allowed to approve a support session' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
  end if;
  if v_row."admin_id" = approver then
    raise exception 'An admin cannot approve their own support session' using errcode = '42501', hint = 'IMPERSONATION_SELF_APPROVAL';
  end if;
  if v_row."approved_by" is not null then
    if v_row."approved_by" = approver then
      return jsonb_build_object(
    'id', v_row."id",
    'admin_id', v_row."admin_id",
    'target_user_id', v_row."target_id",
    'reason', v_row."reason",
    'tenant', v_row."tenant_id",
    'read_only', v_row."read_only",
    'metadata', v_row."metadata",
    'requested_at', v_row."requested_at",
    'expires_at', v_row."expires_at",
    'approved_by', v_row."approved_by",
    'approved_at', v_row."approved_at",
    'session_id', v_row."session_id"
  );
    end if;
    raise exception 'Support request % is already approved', request_id using errcode = 'P0001', hint = 'IMPERSONATION_REQUEST_DECIDED';
  end if;
  if v_row."session_id" is not null or v_row."expires_at" <= now() then
    raise exception 'Support request % has expired or was used', request_id using errcode = 'P0001', hint = 'IMPERSONATION_REQUEST_CLOSED';
  end if;
  update "better_supabase"."support_requests" x set "approved_by" = approver, "approved_at" = now()
  where x."id" = request_id
  returning * into v_row;
  perform "better_supabase"."approval_settle"('support_request', request_id::text, 'start', 'approved', approver);
  return jsonb_build_object(
    'id', v_row."id",
    'admin_id', v_row."admin_id",
    'target_user_id', v_row."target_id",
    'reason', v_row."reason",
    'tenant', v_row."tenant_id",
    'read_only', v_row."read_only",
    'metadata', v_row."metadata",
    'requested_at', v_row."requested_at",
    'expires_at', v_row."expires_at",
    'approved_by', v_row."approved_by",
    'approved_at', v_row."approved_at",
    'session_id', v_row."session_id"
  );
end;
$$;

revoke execute
  on function "better_supabase"."apply_support_approval"(uuid, uuid)
  from public, anon, authenticated;

-- Whether the caller may approve the waiting request: never its requester.
create or replace function "better_supabase"."support_request_approvable" (
  request_id uuid
)
  returns boolean
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
declare
  v_row "better_supabase"."support_requests";
begin
  select * into v_row from "better_supabase"."support_requests" x where x."id" = support_request_approvable.request_id;
  return found and v_row."approved_by" is null and v_row."session_id" is null
    and v_row."expires_at" > now()
    and (select auth.uid()) is not null and v_row."admin_id" <> (select auth.uid())
    and coalesce("better_supabase"."is_platform"('impersonation.start'), false);
end;
$$;

revoke execute
  on function "better_supabase"."support_request_approvable"(uuid)
  from public, anon, authenticated;

-- Closes a waiting request whose approval was rejected, so no start uses it.
create or replace function "better_supabase"."close_support_request" (
  request_id uuid
)
  returns void
  language sql
  security definer
  set search_path = ''
  as $$
  update "better_supabase"."support_requests" x set "expires_at" = least(x."expires_at", now())
  where x."id" = $1 and x."approved_by" is null and x."session_id" is null;
$$;

revoke execute
  on function "better_supabase"."close_support_request"(uuid)
  from public, anon, authenticated;

-- Parameters are positional below: in SQL functions a column name wins over a
-- parameter of the same name.
-- A request, for the service role, its requester and the admins who may approve it.
create or replace function "better_supabase"."support_request" (
  request_id uuid
)
  returns jsonb
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select jsonb_build_object(
    'id', x."id",
    'admin_id', x."admin_id",
    'target_user_id', x."target_id",
    'reason', x."reason",
    'tenant', x."tenant_id",
    'read_only', x."read_only",
    'metadata', x."metadata",
    'requested_at', x."requested_at",
    'expires_at', x."expires_at",
    'approved_by', x."approved_by",
    'approved_at', x."approved_at",
    'session_id', x."session_id"
  )
  from "better_supabase"."support_requests" x
  where x."id" = $1
    and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or x."admin_id" = auth.uid() or "better_supabase"."is_platform"('impersonation.start'))
$$;

-- The approved request a start would use, or null; the caller is the admin,
-- or admin_id for the service role.
create or replace function "better_supabase"."approved_support_request" (
  target    uuid,
  tenant    uuid    default null,
  read_only boolean default true,
  admin_id  uuid    default null
)
  returns jsonb
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select jsonb_build_object(
    'id', x."id",
    'admin_id', x."admin_id",
    'target_user_id', x."target_id",
    'reason', x."reason",
    'tenant', x."tenant_id",
    'read_only', x."read_only",
    'metadata', x."metadata",
    'requested_at', x."requested_at",
    'expires_at', x."expires_at",
    'approved_by', x."approved_by",
    'approved_at', x."approved_at",
    'session_id', x."session_id"
  )
  from "better_supabase"."support_requests" x
  where x."admin_id" = case when coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') then $4 else auth.uid() end
    and x."target_id" = $1
    and x."tenant_id" is not distinct from $2
    and (not x."read_only" or coalesce($3, true))
    and x."approved_by" is not null
    and x."approved_by" <> case when coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') then $4 else auth.uid() end
    and x."session_id" is null
    and x."expires_at" > now()
  order by x."approved_at" desc
  limit 1
$$;

-- Starts a support session: the admin sees the app as target until it expires
-- or ends. An admin has one active session; starting another ends the first.
-- It needs a request another admin approved (request_support_session, then
-- approve_support_request) for the same target, tenant and read-only flag.
-- Errors carry a code in the hint: IMPERSONATION_FORBIDDEN, IMPERSONATION_SELF,
-- IMPERSONATION_TARGET_MISSING, IMPERSONATION_TTL, IMPERSONATION_REASON_REQUIRED,
-- IMPERSONATION_KIND, IMPERSONATION_TENANT_REQUIRED, IMPERSONATION_TARGET_NOT_MEMBER, IMPERSONATION_APPROVAL_REQUIRED.
create or replace function "better_supabase"."start_support_session" (
  target    uuid,
  reason    text     default null,
  ttl       interval default '30 minutes',
  read_only boolean  default true,
  metadata  jsonb    default '{}',
  tenant    uuid     default null,
  admin_id  uuid     default null,
  kind      text     default null
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_variable
declare
  service boolean := coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin');
  admin uuid;
  session_id uuid;
  started jsonb;
  session_kind text;
  read_only_forced boolean;
  auth_max_ttl interval;
  session_grant text;
  ttl_limit interval;
  kind_scoped boolean;
  approval_id uuid;
  approver uuid;
begin
  if service then
    admin := admin_id;
    if admin is null then
      raise exception 'admin_id is required for the service role' using errcode = '22023', hint = 'IMPERSONATION_FORBIDDEN';
    end if;
  else
    admin := auth.uid();
    if admin is null or (admin_id is not null and admin_id <> admin) then
      raise exception 'Not allowed to start a support session' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
    end if;
  end if;
  if target = admin then
    raise exception 'An admin cannot start a support session as themselves' using errcode = '22023', hint = 'IMPERSONATION_SELF';
  end if;
  if not exists (select 1 from auth.users u where u.id = target) then
    raise exception 'No user %', target using errcode = 'P0002', hint = 'IMPERSONATION_TARGET_MISSING';
  end if;
    session_kind := null;
  read_only_forced := false;
  auth_max_ttl := null;
  session_grant := null;
  if service then
    session_kind := coalesce(nullif(kind, ''), 'support');
  else
  if session_kind is null then
    if to_regprocedure('better_supabase.platform_support_authorizer(uuid, uuid, uuid, jsonb)') is null then
      raise exception 'Support authorizer better_supabase.platform_support_authorizer is not installed' using errcode = '42501', hint = 'IMPERSONATION_AUTHORIZER_MISSING';
    end if;
    select a.kind, a.read_only_forced, a.max_ttl, a.grant_ref
      into session_kind, read_only_forced, auth_max_ttl, session_grant
    from better_supabase.platform_support_authorizer(admin, target, tenant, coalesce(metadata, '{}'::jsonb) || case when kind is null then '{}'::jsonb else jsonb_build_object('kind', kind) end) a;
    if session_kind is null then
      read_only_forced := false;
      auth_max_ttl := null;
      session_grant := null;
    end if;
  end if;
    if session_kind is null then
      raise exception 'Not allowed to start a support session' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
    end if;
  end if;
  if session_kind <> all ('{support}'::text[]) then
    raise exception 'This support session kind is not configured' using errcode = '22023', hint = 'IMPERSONATION_KIND';
  end if;
  if kind is not null and kind <> session_kind then
    raise exception 'The authorizer returned a different session kind' using errcode = '22023', hint = 'IMPERSONATION_KIND';
  end if;
  kind_scoped := false;
  if kind_scoped and tenant is null then
    raise exception 'This support session kind requires organization_id' using errcode = '22023', hint = 'IMPERSONATION_TENANT_REQUIRED';
  end if;
  ttl_limit := '4 hours'::interval;
  if auth_max_ttl is not null and auth_max_ttl < ttl_limit then
    ttl_limit := auth_max_ttl;
  end if;
  if null::interval is not null and (null::interval) < ttl_limit then
    ttl_limit := null::interval;
  end if;
  if read_only_forced then
    read_only := true;
  end if;
  if ttl <= interval '0' or ttl > ttl_limit then
    raise exception 'ttl must be between 0 and %', ttl_limit using errcode = '22023', hint = 'IMPERSONATION_TTL';
  end if;
  -- Viewing the app as platform staff would hand the admin that staff's reach.
  if (exists (
    select 1 from auth.users u
    where u.id = target and jsonb_typeof(u.raw_app_meta_data -> 'platform_permissions') = 'array'
      and jsonb_array_length(u.raw_app_meta_data -> 'platform_permissions') > 0
  ) or exists (
    select 1 from "permdock"."user_roles" a where a."user_id" = target
  )) then
    raise exception 'A support session cannot target platform staff' using errcode = '42501', hint = 'IMPERSONATION_TARGET_PLATFORM';
  end if;
  if not coalesce(read_only, true) then
    raise exception 'Support sessions are read-only (blocks.impersonation.options.allowWrites)' using errcode = '42501', hint = 'IMPERSONATION_WRITES_DISABLED';
  end if;
  if coalesce(btrim(reason), '') = '' then
    raise exception 'A reason is required' using errcode = '22023', hint = 'IMPERSONATION_REASON_REQUIRED';
  end if;
  -- A second admin approved this start: the approval is consumed below.
  select x."id", x."approved_by" into approval_id, approver
  from "better_supabase"."support_requests" x
  where x."admin_id" = admin
    and x."target_id" = target
    and x."tenant_id" is not distinct from tenant
    and (not x."read_only" or coalesce(read_only, true))
    and x."approved_by" is not null
    and x."approved_by" <> admin
    and x."session_id" is null
    and x."expires_at" > now()
  order by x."approved_at" desc
  limit 1
  for update;
  if approval_id is null then
    raise exception 'A second admin must approve this support session (approve_support_request)' using errcode = '42501', hint = 'IMPERSONATION_APPROVAL_REQUIRED';
  end if;
  declare
    v_hook regprocedure := to_regprocedure('"public"."before_support_start"(uuid, uuid, text, jsonb, uuid, text)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid, $2::uuid, $3::text, $4::jsonb, $5::uuid, $6::text)', v_hook::oid::regproc)
        using admin, target, reason, metadata, tenant, session_kind;
    else
      v_hook := to_regprocedure('"public"."before_support_start"(uuid, uuid, text, jsonb)');
      if v_hook is not null then
        execute format('select %s($1::uuid, $2::uuid, $3::text, $4::jsonb)', v_hook::oid::regproc)
          using admin, target, reason, metadata;
      end if;
    end if;
  end;
  update "better_supabase"."support_sessions" s set "ended_at" = now(), "ended_by" = 'admin'
  where s."admin_id" = admin and s."ended_at" is null;
  insert into "better_supabase"."support_sessions" ("admin_id", "target_id", "reason", "tenant_id", "read_only", "expires_at", "metadata", "kind", "tenant_scoped", "grant_ref")
  values (admin, target, coalesce(reason, ''), tenant, read_only, now() + ttl, coalesce(metadata, '{}'), session_kind, kind_scoped, session_grant)
  returning "id" into session_id;
  update "better_supabase"."support_requests" x set "session_id" = session_id where x."id" = approval_id;
  select jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) into started from "better_supabase"."support_sessions" s where s."id" = session_id;
  declare
    v_hook regprocedure := to_regprocedure('"public"."after_support_start"(uuid)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid)', v_hook::oid::regproc)
        using session_id;
    end if;
  end;
  perform better_supabase.audit_event(
    event_type => 'support_session.started',
    category => 'security',
    target_type => 'user',
    record_id => target::text,
    tenant => (tenant)::uuid,
    metadata => jsonb_build_object('session_id', session_id, 'reason', reason, 'read_only', read_only, 'kind', session_kind, 'request_id', approval_id, 'approved_by', approver),
    idempotency_key => 'support_session.started:' || session_id,
    actor_id => admin,
    support_session => session_id,
    impersonated_by => admin,
    impersonation_reason => reason
  );
  return started;
end;
$$;

-- Ends a session. The admin who started it ends their own ('admin');
-- platform staff with the revoke permission end anyone's ('revoked'). Only
-- the service role chooses ended_by, for example 'expired' from a sweep.
create or replace function "better_supabase"."end_support_session" (
  session_id uuid,
  ended_by   text default 'admin'
)
  returns boolean
  language plpgsql
  security definer
  set search_path = ''
  as $$
#variable_conflict use_variable
declare
  service boolean := coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin');
  ended jsonb;
begin
  if service and ended_by not in ('admin', 'expired', 'revoked', 'grant_revoked') then
    raise exception 'ended_by must be admin, expired, revoked or grant_revoked' using errcode = '22023';
  end if;
  update "better_supabase"."support_sessions" s set "ended_at" = now(), "ended_by" = case
      when service then ended_by
      when s."admin_id" = auth.uid() then 'admin'
      else 'revoked'
    end
  where s."id" = session_id and s."ended_at" is null
    and (service or s."admin_id" = auth.uid()
      or "better_supabase"."is_platform"('impersonation.revoke'))
  returning jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) into ended;
  if not service then
    ended_by := case when (ended ->> 'admin_id')::uuid = auth.uid() then 'admin' else 'revoked' end;
  end if;
  if ended is null then
    return false;
  end if;
  declare
    v_hook regprocedure := to_regprocedure('"public"."after_support_end"(uuid)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid)', v_hook::oid::regproc)
        using session_id;
    end if;
  end;
  perform better_supabase.audit_event(
    event_type => 'support_session.ended',
    category => 'security',
    target_type => 'user',
    record_id => ended ->> 'target_user_id',
    tenant => ((ended ->> 'tenant')::uuid)::uuid,
    metadata => jsonb_build_object('session_id', session_id, 'ended_by', ended_by, 'kind', ended ->> 'kind'),
    idempotency_key => 'support_session.ended:' || session_id,
    actor_id => case when service then (ended ->> 'admin_id')::uuid else auth.uid() end,
    support_session => session_id,
    impersonated_by => (ended ->> 'admin_id')::uuid,
    impersonation_reason => ended ->> 'reason'
  );
  return true;
end;
$$;

create or replace function "better_supabase"."end_support_session_internal" (
  session_id uuid,
  ended_by   text
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
declare
  ended jsonb;
begin
  update "better_supabase"."support_sessions" s set "ended_at" = now(), "ended_by" = end_support_session_internal.ended_by
  where s."id" = session_id and s."ended_at" is null
  returning jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) into ended;
  if ended is null then
    return null;
  end if;
  declare
    v_hook regprocedure := to_regprocedure('"public"."after_support_end"(uuid)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid)', v_hook::oid::regproc)
        using session_id;
    end if;
  end;
  perform better_supabase.audit_event(
    event_type => 'support_session.ended',
    category => 'security',
    target_type => 'user',
    record_id => ended ->> 'target_user_id',
    tenant => ((ended ->> 'tenant')::uuid)::uuid,
    metadata => jsonb_build_object('session_id', session_id, 'ended_by', ended_by, 'kind', ended ->> 'kind'),
    idempotency_key => 'support_session.ended:' || session_id,
    actor_id => (ended ->> 'admin_id')::uuid,
    support_session => session_id,
    impersonated_by => (ended ->> 'admin_id')::uuid,
    impersonation_reason => ended ->> 'reason'
  );
  return ended;
end;
$$;

create or replace function "better_supabase"."apply_support_grant_end" (
  grant_ref text,
  admin     uuid default null
)
  returns setof jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
declare
  ended_id uuid;
  ended jsonb;
begin
  if grant_ref is null or btrim(grant_ref) = '' then
    raise exception 'grant_ref is required' using errcode = '22023', hint = 'IMPERSONATION_GRANT_REQUIRED';
  end if;
  for ended_id in
    select s."id" from "better_supabase"."support_sessions" s
    where s."grant_ref" = apply_support_grant_end.grant_ref
      and s."ended_at" is null
      and (apply_support_grant_end.admin is null or s."admin_id" = apply_support_grant_end.admin)
    for update
  loop
    ended := "better_supabase"."end_support_session_internal"(ended_id, 'grant_revoked');
    if ended is not null then
      return next ended;
    end if;
  end loop;
end;
$$;

create or replace function "better_supabase"."end_support_sessions_by_grant" (
  grant_ref text
)
  returns setof jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')) then
    raise exception 'Only the service role ends support sessions by grant' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
  end if;
  return query select "better_supabase"."apply_support_grant_end"(grant_ref);
end;
$$;

-- Ends the sessions past their expiry, each with ended_by 'expired', and
-- returns them. Run it from a cron job as the service role.
create or replace function "better_supabase"."expire_support_sessions"()
  returns setof jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
declare
  expired_id uuid;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')) then
    raise exception 'Only the service role expires support sessions' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
  end if;
  for expired_id in
    select s."id" from "better_supabase"."support_sessions" s
    where s."ended_at" is null and s."expires_at" <= now()
    order by s."expires_at"
    for update skip locked
  loop
    if "better_supabase"."end_support_session"(expired_id, 'expired') then
      return next (select jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) from "better_supabase"."support_sessions" s where s."id" = expired_id);
    end if;
  end loop;
end;
$$;

-- Parameters are positional below: in SQL functions a column name wins over a
-- parameter of the same name.
-- The admin's session while it is active, or null. Read for requests that
-- carry the support cookie; one read serves one admin token for a second.
-- Called as the admin, it also checks that the admin may still start sessions,
-- so a revoke or a removed permission applies within that second.
create or replace function "better_supabase"."active_support_session" (
  session_id uuid,
  admin_id   uuid default null
)
  returns jsonb
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  )
  from "better_supabase"."support_sessions" s
  where s."id" = $1
    and s."ended_at" is null
    and s."expires_at" > now()
    and case when coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') then s."admin_id" = $2
      else s."admin_id" = auth.uid() and "better_supabase"."is_platform"('impersonation.start')
    end
$$;

-- Sessions, newest first, for platform staff with the view permission.
create or replace function "better_supabase"."list_support_sessions" (
  admin_id uuid    default null,
  target   uuid    default null,
  active   boolean default null,
  max_rows integer default 50
)
  returns setof jsonb
  language sql
  stable
  security definer
  set search_path = ''
  as $$
  select jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  )
  from "better_supabase"."support_sessions" s
  where (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')
      or "better_supabase"."is_platform"('impersonation.read'))
    and ($1 is null or s."admin_id" = $1)
    and ($2 is null or s."target_id" = $2)
    and ($3 is null
      or $3 = (s."ended_at" is null and s."expires_at" > now()))
  order by s."started_at" desc
  limit $4
$$;

-- Sessions as a keyset page, newest first, for platform staff with the view
-- permission (ADR 1077). filters is { adminId, targetUserId, tenant (each a
-- value or a list), active (true keeps the sessions still running), sort
-- (startedAt, expiresAt), direction, facet, count, limit, after,
-- paged, total, totalCap }.
create or replace function "better_supabase"."page_support_sessions" (
  filters jsonb default '{}'
)
  returns jsonb
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
#variable_conflict use_variable
declare
  v_filters jsonb := coalesce(page_support_sessions.filters, '{}'::jsonb);
  v_limit integer := least(greatest(coalesce((v_filters ->> 'limit')::integer, 50), 1), 200);
  v_after jsonb := v_filters -> 'after';
  v_paged boolean := coalesce((v_filters ->> 'paged')::boolean, false);
  v_total_cap integer := least(greatest(coalesce((v_filters ->> 'totalCap')::integer, 10000), 1), 100000);
  v_items jsonb;
  v_more boolean;
  v_next jsonb;
  v_total integer;
  v_sort text := nullif(v_filters ->> 'sort', '');
  v_dir text := nullif(v_filters ->> 'direction', '');
  v_facet text := nullif(v_filters ->> 'facet', '');
  v_count boolean := coalesce((v_filters ->> 'count')::boolean, false);
  v_result jsonb;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')
      or "better_supabase"."is_platform"('impersonation.read')) then
    raise exception 'not allowed to read support sessions' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
  end if;
  if v_filters ? 'offset' then
    raise exception 'offset paging was removed; pass after, the nextCursor of the previous page' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  if v_facet is not null then
    if v_facet not in ('readOnly') then
      raise exception 'facet is one of readOnly' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
    end if;
    with s as (
      select (case v_facet when 'readOnly' then (s."read_only"::text)::text end) as v
      from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
      limit v_total_cap + 1
    )
    select jsonb_build_object('facet', v_facet, 'values', coalesce(jsonb_agg(jsonb_build_object('value', g.v, 'count', jsonb_build_object('value', g.n, 'exact', g.exact)) order by g.n desc, g.v), '[]'::jsonb))
    into v_result
    from (
      select s.v, count(*) as n, (select count(*) from s) <= v_total_cap as exact
      from s where s.v is not null group by s.v order by n desc, s.v limit 100
    ) g;
    return v_result;
  end if;
  if v_count then
    select count(*) into v_total from (
      select 1 from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
      limit v_total_cap + 1
    ) c;
    return jsonb_build_object('value', least(v_total, v_total_cap), 'exact', v_total <= v_total_cap);
  end if;
  if v_sort is not null and v_sort not in ('startedAt', 'expiresAt') then
    raise exception 'sort is one of startedAt, expiresAt' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  if v_dir is not null and v_dir not in ('asc', 'desc') then
    raise exception 'direction is asc or desc' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  if v_sort is null and coalesce(v_dir, 'desc') = 'asc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) as j, jsonb_build_array((s."started_at")::text, (s."id")::text) as k
    from (
      select * from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
        and (v_after is null or (s."started_at", s."id") > ((v_after ->> 0)::timestamptz, (v_after ->> 1)::uuid))
      order by s."started_at" asc, s."id" asc
      limit v_limit + 1
    ) s
  ) p;
  elsif v_sort is null and coalesce(v_dir, 'desc') = 'desc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) as j, jsonb_build_array((s."started_at")::text, (s."id")::text) as k
    from (
      select * from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
        and (v_after is null or (s."started_at" <= (v_after ->> 0)::timestamptz and ((s."started_at" < (v_after ->> 0)::timestamptz) or (s."started_at" = (v_after ->> 0)::timestamptz and s."id" > (v_after ->> 1)::uuid))))
      order by s."started_at" desc, s."id" asc
      limit v_limit + 1
    ) s
  ) p;
  elsif v_sort = 'startedAt' and coalesce(v_dir, 'desc') = 'asc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) as j, jsonb_build_array((s."started_at")::text, (s."id")::text) as k
    from (
      select * from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
        and (v_after is null or (s."started_at", s."id") > ((v_after ->> 0)::timestamptz, (v_after ->> 1)::uuid))
      order by s."started_at" asc, s."id" asc
      limit v_limit + 1
    ) s
  ) p;
  elsif v_sort = 'startedAt' and coalesce(v_dir, 'desc') = 'desc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) as j, jsonb_build_array((s."started_at")::text, (s."id")::text) as k
    from (
      select * from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
        and (v_after is null or (s."started_at" <= (v_after ->> 0)::timestamptz and ((s."started_at" < (v_after ->> 0)::timestamptz) or (s."started_at" = (v_after ->> 0)::timestamptz and s."id" > (v_after ->> 1)::uuid))))
      order by s."started_at" desc, s."id" asc
      limit v_limit + 1
    ) s
  ) p;
  elsif v_sort = 'expiresAt' and coalesce(v_dir, 'desc') = 'asc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) as j, jsonb_build_array((s."expires_at")::text, (s."id")::text) as k
    from (
      select * from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
        and (v_after is null or (s."expires_at", s."id") > ((v_after ->> 0)::timestamptz, (v_after ->> 1)::uuid))
      order by s."expires_at" asc, s."id" asc
      limit v_limit + 1
    ) s
  ) p;
  elsif v_sort = 'expiresAt' and coalesce(v_dir, 'desc') = 'desc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object(
    'id', s."id",
    'admin_id', s."admin_id",
    'target_user_id', s."target_id",
    'reason', s."reason",
    'tenant', s."tenant_id",
    'read_only', s."read_only",
    'started_at', s."started_at",
    'expires_at', s."expires_at",
    'ended_at', s."ended_at",
    'ended_by', s."ended_by",
    'metadata', s."metadata",
    'kind', s."kind",
    'tenant_scoped', s."tenant_scoped",
    'grant_ref', s."grant_ref"
  ) as j, jsonb_build_array((s."expires_at")::text, (s."id")::text) as k
    from (
      select * from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
        and (v_after is null or (s."expires_at" <= (v_after ->> 0)::timestamptz and ((s."expires_at" < (v_after ->> 0)::timestamptz) or (s."expires_at" = (v_after ->> 0)::timestamptz and s."id" > (v_after ->> 1)::uuid))))
      order by s."expires_at" desc, s."id" asc
      limit v_limit + 1
    ) s
  ) p;
  end if;
  if not v_paged then
    return v_items;
  end if;
  if coalesce((v_filters ->> 'total')::boolean, false) then
    select count(*) into v_total from (
      select 1 from "better_supabase"."support_sessions" s
      where (not (v_filters -> 'adminId' is not null and jsonb_typeof(v_filters -> 'adminId') <> 'null' and not (jsonb_typeof(v_filters -> 'adminId') = 'array' and jsonb_array_length(v_filters -> 'adminId') = 0)) or s."admin_id"::text = any((case when jsonb_typeof(v_filters -> 'adminId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'adminId')) else array[v_filters ->> 'adminId'] end)::text[]))
        and (not (v_filters -> 'targetUserId' is not null and jsonb_typeof(v_filters -> 'targetUserId') <> 'null' and not (jsonb_typeof(v_filters -> 'targetUserId') = 'array' and jsonb_array_length(v_filters -> 'targetUserId') = 0)) or s."target_id"::text = any((case when jsonb_typeof(v_filters -> 'targetUserId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'targetUserId')) else array[v_filters ->> 'targetUserId'] end)::text[]))
        and (not (v_filters -> 'tenant' is not null and jsonb_typeof(v_filters -> 'tenant') <> 'null' and not (jsonb_typeof(v_filters -> 'tenant') = 'array' and jsonb_array_length(v_filters -> 'tenant') = 0)) or s."tenant_id"::text = any((case when jsonb_typeof(v_filters -> 'tenant') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'tenant')) else array[v_filters ->> 'tenant'] end)::text[]))
        and (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'active') = 'array' then v_filters #>> '{active,0}' else v_filters ->> 'active' end, '') = 'true', false) or (s."ended_at" is null and s."expires_at" > now()))
      limit v_total_cap + 1
    ) c;
  end if;
  return jsonb_build_object('items', v_items, 'hasMore', v_more, 'nextCursor', case when v_more then v_next end)
    || case when v_total is null then '{}'::jsonb
      else jsonb_build_object('total', least(v_total, v_total_cap), 'totalCapped', v_total > v_total_cap) end;
end;
$$;

-- One support session, or a not-found error, for platform staff with the view
-- permission.
create or replace function "better_supabase"."get_support_session" (
  session_id uuid
)
  returns jsonb
  language plpgsql
  stable
  security definer
  set search_path = ''
  as $$
declare
  v_row "better_supabase"."support_sessions"%rowtype;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')
      or "better_supabase"."is_platform"('impersonation.read')) then
    raise exception 'not allowed to read support sessions' using errcode = '42501', hint = 'IMPERSONATION_FORBIDDEN';
  end if;
  select * into v_row from "better_supabase"."support_sessions" s where s."id" = get_support_session.session_id;
  if not found then
    raise exception 'support session not found' using errcode = 'P0002', hint = 'IMPERSONATION_SESSION_NOT_FOUND';
  end if;
  return jsonb_build_object(
    'id', v_row."id",
    'admin_id', v_row."admin_id",
    'target_user_id', v_row."target_id",
    'reason', v_row."reason",
    'tenant', v_row."tenant_id",
    'read_only', v_row."read_only",
    'started_at', v_row."started_at",
    'expires_at', v_row."expires_at",
    'ended_at', v_row."ended_at",
    'ended_by', v_row."ended_by",
    'metadata', v_row."metadata",
    'kind', v_row."kind",
    'tenant_scoped', v_row."tenant_scoped",
    'grant_ref', v_row."grant_ref"
  );
end;
$$;

create or replace function "better_supabase"."support_target_claims" (
  target     uuid,
  session_id uuid default null
)
  returns jsonb
  language plpgsql
  security definer
  set search_path = ''
  as $$
declare
  base jsonb;
  claims jsonb;
  session_kind text;
  session_tenant uuid;
  session_scoped boolean;
  session_grant text;
begin
  select jsonb_build_object(
    'user_id', u.id,
    'authentication_method', 'support',
    'claims', jsonb_strip_nulls(jsonb_build_object(
      'sub', u.id::text,
      'aud', 'authenticated',
      'role', coalesce(nullif(u.role, ''), 'authenticated'),
      'email', u.email,
      'phone', nullif(u.phone, ''),
      'app_metadata', coalesce(u.raw_app_meta_data, '{}'),
      'user_metadata', coalesce(u.raw_user_meta_data, '{}'),
      'is_anonymous', u.is_anonymous,
      'aal', 'aal1',
      'amr', '[]'::jsonb,
      'session_id', gen_random_uuid()
    ))
  ) into base
  from auth.users u where u.id = target;
  if base is null then
    raise exception 'No user %', target using errcode = 'P0002', hint = 'IMPERSONATION_TARGET_MISSING';
  end if;
  claims := coalesce(permdock.custom_access_token_hook(base) -> 'claims', base -> 'claims');
  if session_id is not null then
    select s."kind", s."tenant_id", s."tenant_scoped", s."grant_ref"
      into session_kind, session_tenant, session_scoped, session_grant
    from "better_supabase"."support_sessions" s
    where s."id" = session_id and s."target_id" = target and s."ended_at" is null;
    if session_kind is null then
      raise exception 'support session not found' using errcode = 'P0002', hint = 'IMPERSONATION_SESSION_NOT_FOUND';
    end if;
    claims := claims || jsonb_build_object('session_kind', session_kind);
    if session_scoped then
      claims := claims || jsonb_build_object('tenant_id', session_tenant);
    end if;
    if session_grant is not null then
      claims := claims || jsonb_build_object('grant_ref', session_grant);
    end if;
  end if;
  return claims;
end;
$$;

revoke execute
  on function
    "better_supabase"."start_support_session"(uuid, text, interval, boolean, jsonb, uuid, uuid,
    text)
  from public, anon;

grant execute
  on function
    "better_supabase"."start_support_session"(uuid, text, interval, boolean, jsonb, uuid, uuid,
    text)
  to authenticated, service_role;

revoke execute on function "better_supabase"."end_support_session"(uuid, text) from public, anon;

grant execute
  on function "better_supabase"."end_support_session"(uuid, text)
  to authenticated, service_role;

revoke execute on function "better_supabase"."active_support_session"(uuid, uuid) from public, anon;

grant execute
  on function "better_supabase"."active_support_session"(uuid, uuid)
  to authenticated, service_role;

revoke execute
  on function "better_supabase"."list_support_sessions"(uuid, uuid, boolean, integer)
  from public, anon;

grant execute
  on function "better_supabase"."list_support_sessions"(uuid, uuid, boolean, integer)
  to authenticated, service_role;

revoke execute on function "better_supabase"."page_support_sessions"(jsonb) from public, anon;

grant execute
  on function "better_supabase"."page_support_sessions"(jsonb)
  to authenticated, service_role;

revoke execute on function "better_supabase"."get_support_session"(uuid) from public, anon;

grant execute
  on function "better_supabase"."get_support_session"(uuid)
  to authenticated, service_role;

revoke execute
  on function
    "better_supabase"."request_support_session"(uuid, text, boolean, jsonb, uuid, uuid, uuid)
  from public, anon;

grant execute
  on function
    "better_supabase"."request_support_session"(uuid, text, boolean, jsonb, uuid, uuid, uuid)
  to authenticated, service_role;

revoke execute on function "better_supabase"."approve_support_request"(uuid, uuid) from public, anon;

grant execute
  on function "better_supabase"."approve_support_request"(uuid, uuid)
  to authenticated, service_role;

revoke execute on function "better_supabase"."support_request"(uuid) from public, anon;

grant execute on function "better_supabase"."support_request"(uuid) to authenticated, service_role;

revoke execute
  on function "better_supabase"."approved_support_request"(uuid, uuid, boolean, uuid)
  from public, anon;

grant execute
  on function "better_supabase"."approved_support_request"(uuid, uuid, boolean, uuid)
  to authenticated, service_role;

revoke execute
  on function "better_supabase"."support_target_claims"(uuid, uuid)
  from public, anon, authenticated;

grant execute on function "better_supabase"."support_target_claims"(uuid, uuid) to service_role;

revoke execute
  on function "better_supabase"."expire_support_sessions"()
  from public, anon, authenticated;

grant execute on function "better_supabase"."expire_support_sessions"() to service_role;

revoke execute
  on function "better_supabase"."end_support_sessions_by_grant"(text)
  from public, anon, authenticated;

grant execute on function "better_supabase"."end_support_sessions_by_grant"(text) to service_role;

-- Tenant isolation (ADR 0099): permissive policies combine with or, so one
-- the app adds would widen the block's. These restrictive policies keep each
-- table to the caller's organizations and what the block's policies grant.
create policy bsb_tenant_scope_select on "better_supabase"."support_sessions"
  as restrictive
  for select
  to public
  using (
    "tenant_id" = any(array(select better_supabase.member_organization_ids()))
    or ((select "better_supabase"."is_platform"('impersonation.read')))
  );

create policy bsb_tenant_scope_insert on "better_supabase"."support_sessions"
  as restrictive
  for insert
  to public
  with check ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_update on "better_supabase"."support_sessions"
  as restrictive
  for update
  to public
  using ("tenant_id" = any(array(select better_supabase.member_organization_ids())))
  with check ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_delete on "better_supabase"."support_sessions"
  as restrictive
  for delete
  to public
  using ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_select on "better_supabase"."support_requests"
  as restrictive
  for select
  to public
  using (
    "tenant_id" = any(array(select better_supabase.member_organization_ids()))
    or ("admin_id" = (select auth.uid())
    or (select "better_supabase"."is_platform"('impersonation.read')))
  );

create policy bsb_tenant_scope_insert on "better_supabase"."support_requests"
  as restrictive
  for insert
  to public
  with check ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_update on "better_supabase"."support_requests"
  as restrictive
  for update
  to public
  using ("tenant_id" = any(array(select better_supabase.member_organization_ids())))
  with check ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

create policy bsb_tenant_scope_delete on "better_supabase"."support_requests"
  as restrictive
  for delete
  to public
  using ("tenant_id" = any(array(select better_supabase.member_organization_ids())));

-- The tenant column every policy above filters on, for tables whose keys
-- don't start with it.
create index "support_sessions_tenant_idx" on "better_supabase"."support_sessions" ("tenant_id");

create index "support_requests_tenant_idx" on "better_supabase"."support_requests" ("tenant_id");
