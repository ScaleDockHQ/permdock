SET local check_function_bodies = off;

DROP FUNCTION "better_supabase"."matching_rules"(uuid, text, text, jsonb, text);

DROP FUNCTION "better_supabase"."run_rules"(uuid, text, text, text, jsonb, text);

CREATE TABLE "better_supabase"."approval_links" (
  "id"         uuid                     NOT NULL DEFAULT gen_random_uuid(),
  "request_id" uuid                     NOT NULL,
  "tenant_id"  uuid                     NOT NULL,
  "approver"   uuid                     NOT NULL,
  "decision"   text                     NOT NULL,
  "token_hash" text                     NOT NULL,
  "version"    text                     NOT NULL,
  "expires_at" timestamp with time zone NOT NULL,
  "used_at"    timestamp with time zone,
  "created_at" timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "approval_links_pkey" PRIMARY KEY (id),
  CONSTRAINT "approval_links_token_hash_key" UNIQUE (token_hash),
  CONSTRAINT "bsb_approval_links_decision_check" CHECK ((decision = ANY (ARRAY['approved'::text, 'rejected'::text]))),
  CONSTRAINT "bsb_approval_links_token_hash_check" CHECK ((token_hash ~ '^[0-9a-f]{64}$'::text))
);

ALTER TABLE "better_supabase"."approval_links"
  ENABLE ROW LEVEL SECURITY;

CREATE TABLE "better_supabase"."automation_occurrences" (
  "tenant_id"  uuid                     NOT NULL,
  "rule_id"    uuid                     NOT NULL,
  "subject_id" text                     NOT NULL,
  "occurrence" text                     NOT NULL,
  "fired_at"   timestamp with time zone NOT NULL DEFAULT now(),
  CONSTRAINT "automation_occurrences_pkey" PRIMARY KEY (rule_id, subject_id, occurrence)
);

ALTER TABLE "better_supabase"."automation_occurrences"
  ENABLE ROW LEVEL SECURITY;

ALTER TABLE "better_supabase"."automations"
  ADD COLUMN "from_conditions" jsonb;

ALTER TABLE "better_supabase"."automations"
  ADD COLUMN "timing" jsonb;

ALTER TABLE "better_supabase"."automations"
  ADD COLUMN "activated_at" timestamp WITH time zone;

CREATE OR REPLACE FUNCTION better_supabase.archive_team (
  team uuid
)
  RETURNS boolean
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_tenant uuid;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select "tenant_id" into v_tenant from "better_supabase"."teams" where "id" = archive_team.team;
  if not found then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.read'), false)) then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.manage'), false)) then
    raise exception 'not allowed to manage teams' using errcode = '42501', hint = 'TEAM_FORBIDDEN';
  end if;
  update "better_supabase"."teams" set "status" = 'archived', "updated_at" = now() where "id" = archive_team.team;
  perform better_supabase.audit_event(
    event_type => 'team.archived',
    category => 'membership',
    target_type => 'team',
    record_id => (archive_team.team)::text,
    tenant => (v_tenant)::uuid,
    metadata => jsonb_build_object('organizationId', v_tenant, 'id', archive_team.team)
  );
  return true;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.cancel_approval (
  request_id uuid,
  reason     text DEFAULT NULL::text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_req "better_supabase"."approval_requests"%rowtype;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select * into v_req from "better_supabase"."approval_requests" r where r."id" = cancel_approval.request_id for update;
  if not found then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or ((coalesce(coalesce(better_supabase.can('tenant', v_req."tenant_id", 'approvals.read'), false), false) and not v_req."subject_type" in ('support_request')) or coalesce(v_req."requested_by" = auth.uid(), false) or coalesce("better_supabase"."approval_eligible"(v_req), false))) then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(v_req."requested_by" = auth.uid(), false) or coalesce(better_supabase.can('tenant', v_req."tenant_id", 'approvals.manage'), false)) then
    raise exception 'only the requester or a manager can cancel this request' using errcode = '42501', hint = 'APPROVAL_FORBIDDEN';
  end if;
  if v_req."status" <> 'pending' then
    raise exception 'this request is no longer pending' using errcode = '22023', hint = 'APPROVAL_CLOSED';
  end if;
  update "better_supabase"."approval_requests" r set "status" = 'cancelled', "decided_at" = now()
    where r."id" = v_req."id" returning * into v_req;
  perform better_supabase.audit_event(
    event_type => 'approval.cancelled',
    category => 'data',
    target_type => 'approval_request',
    record_id => v_req."id"::text,
    summary => 'cancelled' || ' ' || v_req."action" || ' on ' || v_req."subject_type" || ' ' || v_req."subject_id" || coalesce(': ' || left(nullif(btrim(cancel_approval.reason), ''), 500), ''),
    tenant => (v_req."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_req."tenant_id"::text, 'subjectType', v_req."subject_type", 'subjectId', v_req."subject_id", 'id', v_req."id", 'action', v_req."action", 'status', v_req."status", 'step', v_req."step") || jsonb_build_object('decidedBy', null, 'comment', null)
  );
  return jsonb_build_object('id', v_req."id", 'organizationId', v_req."tenant_id", 'subjectType', v_req."subject_type", 'subjectId', v_req."subject_id", 'action', v_req."action", 'status', v_req."status", 'step', v_req."step", 'steps', v_req."policy" -> 'steps', 'requestedBy', v_req."requested_by", 'reason', v_req."reason", 'payload', v_req."payload", 'expiresAt', v_req."expires_at", 'decidedAt', v_req."decided_at", 'mode', coalesce(v_req."policy" ->> 'mode', 'authorize'), 'fingerprint', v_req."fingerprint", 'consumedAt', v_req."consumed_at", 'createdAt', v_req."created_at", 'fields', jsonb_build_object('token', v_req."token", 'body', v_req."body"));
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.confirm_approval_link (
  token   text,
  comment text DEFAULT NULL::text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_link "better_supabase"."approval_links"%rowtype;
  v_req "better_supabase"."approval_requests"%rowtype;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  if auth.uid() is null then
    raise exception 'sign in to open this approval link' using errcode = '28000', hint = 'APPROVAL_LINK_SIGNIN_REQUIRED';
  end if;
  select * into v_link from "better_supabase"."approval_links" x
    where x."token_hash" = encode(extensions.digest(convert_to(confirm_approval_link.token, 'utf8'), 'sha256'), 'hex') for update;
  if not found then
    raise exception 'this approval link is not valid' using errcode = 'P0002', hint = 'APPROVAL_LINK_NOT_FOUND';
  end if;
  if v_link."approver" is distinct from auth.uid() then
    raise exception 'this approval link was sent to someone else' using errcode = '42501', hint = 'APPROVAL_LINK_FORBIDDEN';
  end if;
  if v_link."used_at" is not null then
    raise exception 'this approval link was already used' using errcode = 'PT409', hint = 'APPROVAL_LINK_USED';
  end if;
  if v_link."expires_at" <= now() then
    raise exception 'this approval link has expired' using errcode = '22023', hint = 'APPROVAL_LINK_EXPIRED';
  end if;
  select * into v_req from "better_supabase"."approval_requests" r where r."id" = v_link."request_id" for update;
  if not found then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if v_req."status" <> 'pending' or v_link."version" <> encode(extensions.digest(convert_to(jsonb_build_object('status', v_req."status"::text, 'step', v_req."step", 'policy', v_req."policy", 'reason', v_req."reason", 'payload', v_req."payload", 'expiresAt', v_req."expires_at", 'fingerprint', v_req."fingerprint", 'decisions', (select count(*) from "better_supabase"."approval_decisions" x where x."request_id" = v_req."id"))::text, 'utf8'), 'sha256'), 'hex') then
    raise exception 'this approval request changed after the link was sent' using errcode = 'PT409', hint = 'APPROVAL_LINK_STALE';
  end if;
  if false then
    if coalesce(
    (select to_timestamp(max((a.entry ->> 'timestamp')::double precision))
       from jsonb_array_elements(case when jsonb_typeof(auth.jwt() -> 'amr') = 'array' then auth.jwt() -> 'amr' else '[]'::jsonb end) a(entry)
       where a.entry ->> 'timestamp' ~ '^[0-9]+$'),
    to_timestamp(nullif(auth.jwt() ->> 'iat', '')::double precision)) is null or coalesce(
    (select to_timestamp(max((a.entry ->> 'timestamp')::double precision))
       from jsonb_array_elements(case when jsonb_typeof(auth.jwt() -> 'amr') = 'array' then auth.jwt() -> 'amr' else '[]'::jsonb end) a(entry)
       where a.entry ->> 'timestamp' ~ '^[0-9]+$'),
    to_timestamp(nullif(auth.jwt() ->> 'iat', '')::double precision)) < now() - interval '10 minutes' then
      raise exception 'sign in again to confirm this approval' using errcode = '28000', hint = 'APPROVAL_STEP_UP_REQUIRED';
    end if;
    if false and not coalesce(auth.jwt() ->> 'aal', 'aal1') = 'aal2' then
      raise exception 'confirm with your second factor to finish this approval' using errcode = '28000', hint = 'APPROVAL_STEP_UP_REQUIRED';
    end if;
  end if;
  update "better_supabase"."approval_links" x set "used_at" = now() where x."id" = v_link."id";
  return "better_supabase"."decide_approval"(v_req."id", v_link."decision", confirm_approval_link.comment, null);
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.create_organization (
  attrs jsonb
)
  RETURNS uuid
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_variable
declare
  service boolean := coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin');
  owner uuid := case when service then nullif(attrs ->> 'owner_id', '')::uuid else auth.uid() end;
  organization uuid;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  if owner is null then
    raise exception 'An organization needs an owner' using errcode = '42501', hint = 'ORGANIZATION_FORBIDDEN';
  end if;
  if better_supabase.user_disabled(owner) then
    raise exception 'The user is disabled' using errcode = '42501', hint = 'ORGANIZATION_FORBIDDEN';
  end if;
  if jsonb_typeof(create_organization.attrs) = 'object' and exists (
    select 1 from jsonb_object_keys(create_organization.attrs) k where k <> all (array['name', 'slug', 'owner_id']::text[])
  ) then
    raise exception 'Unknown organization attributes: %', (
      select string_agg(k, ', ' order by k) from jsonb_object_keys(create_organization.attrs) k where k <> all (array['name', 'slug', 'owner_id']::text[])
    ) using errcode = '22023', hint = 'ORGANIZATION_ATTRIBUTE_UNKNOWN';
  end if;
  case "better_supabase"."organization_slug_problem"(coalesce(attrs ->> 'slug', ''), null)
    when 'invalid' then raise exception 'Invalid slug "%"', attrs ->> 'slug' using errcode = '23514', hint = 'ORGANIZATION_SLUG_INVALID';
    when 'reserved' then raise exception 'The slug "%" is reserved', attrs ->> 'slug' using errcode = '23514', hint = 'ORGANIZATION_SLUG_RESERVED';
    when 'taken' then raise exception 'The slug "%" is taken', attrs ->> 'slug' using errcode = '23505', hint = 'ORGANIZATION_SLUG_TAKEN';
    else null;
  end case;
  declare
    v_hook regprocedure := to_regprocedure('"public"."before_organization_create"(jsonb, uuid)');
  begin
    if v_hook is not null then
      execute format('select %s($1::jsonb, $2::uuid)', v_hook::oid::regproc)
        using attrs, owner;
    end if;
  end;
  insert into "better_supabase"."organizations" ("name", "slug", "created_by")
  select r."name", r."slug", owner
  from jsonb_populate_record(null::"better_supabase"."organizations", attrs) r
  returning "id" into organization;
  insert into "public"."organization_memberships" ("organization_id", "user_id", "role")
  values (organization, owner, 'owner');
  perform "better_supabase"."seed_tenant_defaults"(organization);
  declare
    v_hook regprocedure := to_regprocedure('"public"."after_organization_create"(uuid, uuid)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid, $2::uuid)', v_hook::oid::regproc)
        using organization, owner;
    end if;
  end;
  perform better_supabase.audit_event(
    event_type => 'organization.created',
    category => 'configuration',
    target_type => 'organization',
    record_id => organization::text,
    tenant => (organization)::uuid,
    metadata => jsonb_build_object('organizationId', organization::text, 'userId', owner, 'role', 'owner')
  );
  return organization;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.create_team_member (
  team   uuid,
  member uuid
)
  RETURNS boolean
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_tenant uuid;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select "tenant_id" into v_tenant from "better_supabase"."teams" where "id" = create_team_member.team;
  if not found then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.read'), false)) then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.manage'), false)) then
    raise exception 'not allowed to manage teams' using errcode = '42501', hint = 'TEAM_FORBIDDEN';
  end if;
  if not exists (
    select 1 from "public"."organization_memberships" m
    where m."organization_id" = v_tenant
      and m."user_id" = create_team_member.member
  ) then
    raise exception 'user is not a member of the tenant' using errcode = '22023', hint = 'TEAM_MEMBER_INVALID';
  end if;
  insert into "better_supabase"."team_members" ("team_id", "user_id", "tenant_id")
  values (create_team_member.team, create_team_member.member, v_tenant)
  on conflict do nothing;
  perform better_supabase.audit_event(
    event_type => 'team_member.added',
    category => 'membership',
    target_type => 'team',
    record_id => (create_team_member.team)::text,
    tenant => (v_tenant)::uuid,
    metadata => jsonb_build_object('organizationId', v_tenant, 'id', create_team_member.team, 'userId', create_team_member.member)
  );
  return true;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.delegate_approval (
  request_id uuid,
  to_user    uuid,
  comment    text DEFAULT NULL::text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_req "better_supabase"."approval_requests"%rowtype;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select * into v_req from "better_supabase"."approval_requests" r where r."id" = delegate_approval.request_id for update;
  if not found then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or ((coalesce(coalesce(better_supabase.can('tenant', v_req."tenant_id", 'approvals.read'), false), false) and not v_req."subject_type" in ('support_request')) or coalesce(v_req."requested_by" = auth.uid(), false) or coalesce("better_supabase"."approval_eligible"(v_req), false))) then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if v_req."status" <> 'pending' then
    raise exception 'this request is no longer pending' using errcode = '22023', hint = 'APPROVAL_CLOSED';
  end if;
  if not "better_supabase"."approval_eligible"(v_req."id") then
    raise exception 'not an approver for this step' using errcode = '42501', hint = 'APPROVAL_FORBIDDEN';
  end if;
  if v_req."subject_type" in ('support_request') then
    raise exception 'the module that filed this request decides who approves it' using errcode = '22023', hint = 'APPROVAL_DELEGATE_INVALID';
  end if;
  if delegate_approval.to_user is null or delegate_approval.to_user = auth.uid() or delegate_approval.to_user = v_req."requested_by" then
    raise exception 'delegate to another user than yourself or the requester' using errcode = '22023', hint = 'APPROVAL_DELEGATE_INVALID';
  end if;
  if not v_req."tenant_id"::text in (
    select t.id::text from permdock.member_organization_ids_for(delegate_approval.to_user) as t(id)
  ) then
    raise exception 'the delegate is not a member of this organization' using errcode = '22023', hint = 'APPROVAL_DELEGATE_INVALID';
  end if;
  insert into "better_supabase"."approval_decisions" ("request_id", "tenant_id", "step", "approver", "decision", "delegate_to", "comment")
  values (v_req."id", v_req."tenant_id", v_req."step", auth.uid(), 'delegated', delegate_approval.to_user, delegate_approval.comment);
  perform better_supabase.audit_event(
    event_type => 'approval.delegated',
    category => 'data',
    target_type => 'approval_request',
    record_id => v_req."id"::text,
    summary => 'delegated' || ' ' || v_req."action" || ' on ' || v_req."subject_type" || ' ' || v_req."subject_id",
    tenant => (v_req."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_req."tenant_id"::text, 'subjectType', v_req."subject_type", 'subjectId', v_req."subject_id", 'id', v_req."id", 'action', v_req."action", 'status', v_req."status", 'step', v_req."step")
  );
  perform "better_supabase"."approval_notify"(v_req."id", 'delegated');
  return jsonb_build_object('id', v_req."id", 'organizationId', v_req."tenant_id", 'subjectType', v_req."subject_type", 'subjectId', v_req."subject_id", 'action', v_req."action", 'status', v_req."status", 'step', v_req."step", 'steps', v_req."policy" -> 'steps', 'requestedBy', v_req."requested_by", 'reason', v_req."reason", 'payload', v_req."payload", 'expiresAt', v_req."expires_at", 'decidedAt', v_req."decided_at", 'mode', coalesce(v_req."policy" ->> 'mode', 'authorize'), 'fingerprint', v_req."fingerprint", 'consumedAt', v_req."consumed_at", 'createdAt', v_req."created_at", 'fields', jsonb_build_object('token', v_req."token", 'body', v_req."body"));
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.delete_team_member (
  team   uuid,
  member uuid
)
  RETURNS boolean
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_tenant uuid;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select "tenant_id" into v_tenant from "better_supabase"."teams" where "id" = delete_team_member.team;
  if not found then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.read'), false)) then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.manage'), false)) then
    raise exception 'not allowed to manage teams' using errcode = '42501', hint = 'TEAM_FORBIDDEN';
  end if;
  delete from "better_supabase"."team_members"
  where "team_id" = delete_team_member.team and "user_id" = delete_team_member.member;
  perform better_supabase.audit_event(
    event_type => 'team_member.deleted',
    category => 'membership',
    target_type => 'team',
    record_id => (delete_team_member.team)::text,
    tenant => (v_tenant)::uuid,
    metadata => jsonb_build_object('organizationId', v_tenant, 'id', delete_team_member.team, 'userId', delete_team_member.member)
  );
  return found;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.end_access (
  request_id uuid
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  SET "IntervalStyle" TO 'iso_8601'
  AS $function$
declare
  v_row "better_supabase"."access_requests"%rowtype;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select * into v_row from "better_supabase"."access_requests" r where r."id" = end_access.request_id for update;
  if not found then
    raise exception 'access request not found' using errcode = 'P0002', hint = 'ACCESS_REQUEST_NOT_FOUND';
  end if;
  -- A request the caller can't read answers as missing (access_requests_read).
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(v_row."user_id" = auth.uid(), false) or coalesce(better_supabase.can('tenant', v_row."tenant_id", 'access_requests.read'), false)) then
    raise exception 'access request not found' using errcode = 'P0002', hint = 'ACCESS_REQUEST_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(v_row."user_id" = auth.uid(), false) or coalesce(better_supabase.can('tenant', v_row."tenant_id", 'access_requests.manage'), false)) then
    raise exception 'not allowed to end this access' using errcode = '42501', hint = 'ACCESS_REQUEST_FORBIDDEN';
  end if;
  if v_row."granted_at" is null or v_row."ended_at" is not null then
    raise exception 'this access isn''t active' using errcode = '22023', hint = 'ACCESS_NOT_GRANTED';
  end if;
  update "better_supabase"."access_requests" r set "ended_at" = now() where r."id" = v_row."id" returning * into v_row;
  perform better_supabase.audit_event(
    event_type => 'access_request.ended',
    category => 'membership',
    target_type => 'user',
    record_id => v_row."user_id"::text,
    tenant => (v_row."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_row."tenant_id"::text, 'userId', v_row."user_id", 'role', v_row."role", 'id', v_row."id", 'approvalId', v_row."approval_id", 'expiresAt', v_row."expires_at", 'target', 'role', 'subjectType', null::text, 'subjectId', null::text, 'action', null::text, 'reason', 'revoked')
  );
  return jsonb_build_object('id', v_row."id", 'organizationId', v_row."tenant_id", 'userId', v_row."user_id", 'role', v_row."role", 'previousRole', v_row."previous_role", 'reason', v_row."reason", 'duration', v_row."duration"::text, 'status', 'ended', 'approvalId', v_row."approval_id", 'grantedAt', v_row."granted_at", 'expiresAt', v_row."expires_at", 'endedAt', v_row."ended_at", 'createdAt', v_row."created_at");
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.get_team (
  team uuid
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_variable
declare
  v_tenant uuid;
  v_row jsonb;
begin
  select x."tenant_id", jsonb_build_object(
    'id', x."id",
    'name', x."name",
    'slug', x."slug",
    'description', x."description",
    'status', x."status",
    'member_ids', coalesce((
      select jsonb_agg(m."user_id" order by m."created_at")
      from "better_supabase"."team_members" m
      where m."team_id" = x."id"
    ), '[]'::jsonb)
  )
    into v_tenant, v_row
    from "better_supabase"."teams" x
    where x."id" = get_team.team;
  if v_row is null then
    return null;
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.read'), false)) then
    return null;
  end if;
  return v_row;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.issue_approval_link (
  request_id uuid,
  approver   uuid,
  decision   text DEFAULT 'approved'::text,
  expires_in text DEFAULT NULL::text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_req "better_supabase"."approval_requests"%rowtype;
  v_token text := encode(extensions.gen_random_bytes(24), 'hex');
  v_expires timestamptz;
  v_id uuid;
begin
  if not coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') then
    raise exception 'only the service role issues approval links' using errcode = '42501', hint = 'APPROVAL_FORBIDDEN';
  end if;
  if issue_approval_link.approver is null or issue_approval_link.decision not in ('approved', 'rejected') then
    raise exception 'a link needs an approver and a decision of approved or rejected' using errcode = '22023', hint = 'APPROVAL_LINK_INVALID';
  end if;
  if issue_approval_link.expires_in is not null and issue_approval_link.expires_in !~ '^[0-9]+ (seconds?|minutes?|hours?|days?)$' then
    raise exception 'expires_in looks like 3 days' using errcode = '22023', hint = 'APPROVAL_LINK_INVALID';
  end if;
  select * into v_req from "better_supabase"."approval_requests" r where r."id" = issue_approval_link.request_id for update;
  if not found then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if v_req."status" <> 'pending' then
    raise exception 'this request is no longer pending' using errcode = '22023', hint = 'APPROVAL_CLOSED';
  end if;
  if exists (select 1 from "better_supabase"."approval_items" x where x."request_id" = v_req."id") then
    raise exception 'a request with items is decided in the app, not from a link' using errcode = '22023', hint = 'APPROVAL_LINK_INVALID';
  end if;
  v_expires := now() + coalesce(issue_approval_link.expires_in, '3 days')::interval;
  if v_req."expires_at" is not null then
    v_expires := least(v_expires, v_req."expires_at");
  end if;
  insert into "better_supabase"."approval_links" ("request_id", "tenant_id", "approver", "decision", "token_hash", "version", "expires_at")
  values (v_req."id", v_req."tenant_id", issue_approval_link.approver, issue_approval_link.decision, encode(extensions.digest(convert_to(v_token, 'utf8'), 'sha256'), 'hex'), encode(extensions.digest(convert_to(jsonb_build_object('status', v_req."status"::text, 'step', v_req."step", 'policy', v_req."policy", 'reason', v_req."reason", 'payload', v_req."payload", 'expiresAt', v_req."expires_at", 'fingerprint', v_req."fingerprint", 'decisions', (select count(*) from "better_supabase"."approval_decisions" x where x."request_id" = v_req."id"))::text, 'utf8'), 'sha256'), 'hex'), v_expires)
  returning "id" into v_id;
  return jsonb_build_object('id', v_id, 'token', v_token, 'requestId', v_req."id", 'decision', issue_approval_link.decision, 'expiresAt', v_expires);
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.list_access_requests (
  tenant  uuid,
  filters jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  SET "IntervalStyle" TO 'iso_8601'
  AS $function$
#variable_conflict use_variable
declare
  v_filters jsonb := coalesce(list_access_requests.filters, '{}'::jsonb);
  v_limit integer := least(greatest(coalesce((v_filters ->> 'limit')::integer, 50), 1), 200);
  v_offset integer := greatest(coalesce((v_filters ->> 'offset')::integer, 0), 0);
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
  if v_filters ? 'after' and v_filters ? 'offset' then
    raise exception 'after and offset are two ways to page; pass one' using errcode = '22023', hint = 'ACCESS_REQUEST_INVALID';
  end if;
  if v_facet is not null then
    if v_facet not in ('status', 'role') then
      raise exception 'facet is one of status, role' using errcode = '22023', hint = 'ACCESS_REQUEST_INVALID';
    end if;
    with s as (
      select (case v_facet when 'status' then (r.bs_status)::text when 'role' then (r."role")::text end) as v
      from (select q.*, case when q."ended_at" is not null then 'ended' when q."granted_at" is not null then 'granted' else coalesce(x."status", 'pending') end as bs_status from "better_supabase"."access_requests" q left join "better_supabase"."approval_requests" x on x."id" = q."approval_id") r
      where r."tenant_id" = list_access_requests.tenant
        and (r."user_id" = auth.uid() or (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'mine') = 'array' then v_filters #>> '{mine,0}' else v_filters ->> 'mine' end, '') = 'true', false) and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', list_access_requests.tenant, 'access_requests.read'), false))))
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (r.bs_status)::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'role' is not null and jsonb_typeof(v_filters -> 'role') <> 'null' and not (jsonb_typeof(v_filters -> 'role') = 'array' and jsonb_array_length(v_filters -> 'role') = 0)) or r."role"::text = any((case when jsonb_typeof(v_filters -> 'role') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'role')) else array[v_filters ->> 'role'] end)::text[]))
        and (not (v_filters -> 'before' is not null and jsonb_typeof(v_filters -> 'before') <> 'null' and not (jsonb_typeof(v_filters -> 'before') = 'array' and jsonb_array_length(v_filters -> 'before') = 0)) or r."created_at" < (nullif(case when jsonb_typeof(v_filters -> 'before') = 'array' then v_filters #>> '{before,0}' else v_filters ->> 'before' end, ''))::timestamptz)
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
      select 1 from (select q.*, case when q."ended_at" is not null then 'ended' when q."granted_at" is not null then 'granted' else coalesce(x."status", 'pending') end as bs_status from "better_supabase"."access_requests" q left join "better_supabase"."approval_requests" x on x."id" = q."approval_id") r
      where r."tenant_id" = list_access_requests.tenant
        and (r."user_id" = auth.uid() or (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'mine') = 'array' then v_filters #>> '{mine,0}' else v_filters ->> 'mine' end, '') = 'true', false) and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', list_access_requests.tenant, 'access_requests.read'), false))))
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (r.bs_status)::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'role' is not null and jsonb_typeof(v_filters -> 'role') <> 'null' and not (jsonb_typeof(v_filters -> 'role') = 'array' and jsonb_array_length(v_filters -> 'role') = 0)) or r."role"::text = any((case when jsonb_typeof(v_filters -> 'role') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'role')) else array[v_filters ->> 'role'] end)::text[]))
        and (not (v_filters -> 'before' is not null and jsonb_typeof(v_filters -> 'before') <> 'null' and not (jsonb_typeof(v_filters -> 'before') = 'array' and jsonb_array_length(v_filters -> 'before') = 0)) or r."created_at" < (nullif(case when jsonb_typeof(v_filters -> 'before') = 'array' then v_filters #>> '{before,0}' else v_filters ->> 'before' end, ''))::timestamptz)
      limit v_total_cap + 1
    ) c;
    return jsonb_build_object('value', least(v_total, v_total_cap), 'exact', v_total <= v_total_cap);
  end if;
  if v_sort is not null and v_sort not in ('createdAt') then
    raise exception 'sort is one of createdAt' using errcode = '22023', hint = 'ACCESS_REQUEST_INVALID';
  end if;
  if v_dir is not null and v_dir not in ('asc', 'desc') then
    raise exception 'direction is asc or desc' using errcode = '22023', hint = 'ACCESS_REQUEST_INVALID';
  end if;
  if v_sort is null and coalesce(v_dir, 'desc') = 'asc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'ACCESS_REQUEST_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', r."id", 'organizationId', r."tenant_id", 'userId', r."user_id", 'role', r."role", 'previousRole', r."previous_role", 'reason', r."reason", 'duration', r."duration"::text, 'status', r.bs_status, 'approvalId', r."approval_id", 'grantedAt', r."granted_at", 'expiresAt', r."expires_at", 'endedAt', r."ended_at", 'createdAt', r."created_at") as j, jsonb_build_array((r."created_at")::text, (r."id")::text) as k
    from (
      select * from (select q.*, case when q."ended_at" is not null then 'ended' when q."granted_at" is not null then 'granted' else coalesce(x."status", 'pending') end as bs_status from "better_supabase"."access_requests" q left join "better_supabase"."approval_requests" x on x."id" = q."approval_id") r
      where r."tenant_id" = list_access_requests.tenant
        and (r."user_id" = auth.uid() or (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'mine') = 'array' then v_filters #>> '{mine,0}' else v_filters ->> 'mine' end, '') = 'true', false) and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', list_access_requests.tenant, 'access_requests.read'), false))))
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (r.bs_status)::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'role' is not null and jsonb_typeof(v_filters -> 'role') <> 'null' and not (jsonb_typeof(v_filters -> 'role') = 'array' and jsonb_array_length(v_filters -> 'role') = 0)) or r."role"::text = any((case when jsonb_typeof(v_filters -> 'role') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'role')) else array[v_filters ->> 'role'] end)::text[]))
        and (not (v_filters -> 'before' is not null and jsonb_typeof(v_filters -> 'before') <> 'null' and not (jsonb_typeof(v_filters -> 'before') = 'array' and jsonb_array_length(v_filters -> 'before') = 0)) or r."created_at" < (nullif(case when jsonb_typeof(v_filters -> 'before') = 'array' then v_filters #>> '{before,0}' else v_filters ->> 'before' end, ''))::timestamptz)
        and (v_after is null or (r."created_at" >= (v_after ->> 0)::timestamptz and ((r."created_at" > (v_after ->> 0)::timestamptz) or (r."created_at" = (v_after ->> 0)::timestamptz and r."id" < (v_after ->> 1)::uuid))))
      order by r."created_at" asc, r."id" desc
      limit v_limit + 1 offset v_offset
    ) r
  ) p;
  elsif v_sort is null and coalesce(v_dir, 'desc') = 'desc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'ACCESS_REQUEST_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', r."id", 'organizationId', r."tenant_id", 'userId', r."user_id", 'role', r."role", 'previousRole', r."previous_role", 'reason', r."reason", 'duration', r."duration"::text, 'status', r.bs_status, 'approvalId', r."approval_id", 'grantedAt', r."granted_at", 'expiresAt', r."expires_at", 'endedAt', r."ended_at", 'createdAt', r."created_at") as j, jsonb_build_array((r."created_at")::text, (r."id")::text) as k
    from (
      select * from (select q.*, case when q."ended_at" is not null then 'ended' when q."granted_at" is not null then 'granted' else coalesce(x."status", 'pending') end as bs_status from "better_supabase"."access_requests" q left join "better_supabase"."approval_requests" x on x."id" = q."approval_id") r
      where r."tenant_id" = list_access_requests.tenant
        and (r."user_id" = auth.uid() or (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'mine') = 'array' then v_filters #>> '{mine,0}' else v_filters ->> 'mine' end, '') = 'true', false) and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', list_access_requests.tenant, 'access_requests.read'), false))))
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (r.bs_status)::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'role' is not null and jsonb_typeof(v_filters -> 'role') <> 'null' and not (jsonb_typeof(v_filters -> 'role') = 'array' and jsonb_array_length(v_filters -> 'role') = 0)) or r."role"::text = any((case when jsonb_typeof(v_filters -> 'role') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'role')) else array[v_filters ->> 'role'] end)::text[]))
        and (not (v_filters -> 'before' is not null and jsonb_typeof(v_filters -> 'before') <> 'null' and not (jsonb_typeof(v_filters -> 'before') = 'array' and jsonb_array_length(v_filters -> 'before') = 0)) or r."created_at" < (nullif(case when jsonb_typeof(v_filters -> 'before') = 'array' then v_filters #>> '{before,0}' else v_filters ->> 'before' end, ''))::timestamptz)
        and (v_after is null or (r."created_at", r."id") < ((v_after ->> 0)::timestamptz, (v_after ->> 1)::uuid))
      order by r."created_at" desc, r."id" desc
      limit v_limit + 1 offset v_offset
    ) r
  ) p;
  elsif v_sort = 'createdAt' and coalesce(v_dir, 'desc') = 'asc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'ACCESS_REQUEST_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', r."id", 'organizationId', r."tenant_id", 'userId', r."user_id", 'role', r."role", 'previousRole', r."previous_role", 'reason', r."reason", 'duration', r."duration"::text, 'status', r.bs_status, 'approvalId', r."approval_id", 'grantedAt', r."granted_at", 'expiresAt', r."expires_at", 'endedAt', r."ended_at", 'createdAt', r."created_at") as j, jsonb_build_array((r."created_at")::text, (r."id")::text) as k
    from (
      select * from (select q.*, case when q."ended_at" is not null then 'ended' when q."granted_at" is not null then 'granted' else coalesce(x."status", 'pending') end as bs_status from "better_supabase"."access_requests" q left join "better_supabase"."approval_requests" x on x."id" = q."approval_id") r
      where r."tenant_id" = list_access_requests.tenant
        and (r."user_id" = auth.uid() or (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'mine') = 'array' then v_filters #>> '{mine,0}' else v_filters ->> 'mine' end, '') = 'true', false) and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', list_access_requests.tenant, 'access_requests.read'), false))))
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (r.bs_status)::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'role' is not null and jsonb_typeof(v_filters -> 'role') <> 'null' and not (jsonb_typeof(v_filters -> 'role') = 'array' and jsonb_array_length(v_filters -> 'role') = 0)) or r."role"::text = any((case when jsonb_typeof(v_filters -> 'role') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'role')) else array[v_filters ->> 'role'] end)::text[]))
        and (not (v_filters -> 'before' is not null and jsonb_typeof(v_filters -> 'before') <> 'null' and not (jsonb_typeof(v_filters -> 'before') = 'array' and jsonb_array_length(v_filters -> 'before') = 0)) or r."created_at" < (nullif(case when jsonb_typeof(v_filters -> 'before') = 'array' then v_filters #>> '{before,0}' else v_filters ->> 'before' end, ''))::timestamptz)
        and (v_after is null or (r."created_at" >= (v_after ->> 0)::timestamptz and ((r."created_at" > (v_after ->> 0)::timestamptz) or (r."created_at" = (v_after ->> 0)::timestamptz and r."id" < (v_after ->> 1)::uuid))))
      order by r."created_at" asc, r."id" desc
      limit v_limit + 1 offset v_offset
    ) r
  ) p;
  elsif v_sort = 'createdAt' and coalesce(v_dir, 'desc') = 'desc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'ACCESS_REQUEST_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', r."id", 'organizationId', r."tenant_id", 'userId', r."user_id", 'role', r."role", 'previousRole', r."previous_role", 'reason', r."reason", 'duration', r."duration"::text, 'status', r.bs_status, 'approvalId', r."approval_id", 'grantedAt', r."granted_at", 'expiresAt', r."expires_at", 'endedAt', r."ended_at", 'createdAt', r."created_at") as j, jsonb_build_array((r."created_at")::text, (r."id")::text) as k
    from (
      select * from (select q.*, case when q."ended_at" is not null then 'ended' when q."granted_at" is not null then 'granted' else coalesce(x."status", 'pending') end as bs_status from "better_supabase"."access_requests" q left join "better_supabase"."approval_requests" x on x."id" = q."approval_id") r
      where r."tenant_id" = list_access_requests.tenant
        and (r."user_id" = auth.uid() or (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'mine') = 'array' then v_filters #>> '{mine,0}' else v_filters ->> 'mine' end, '') = 'true', false) and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', list_access_requests.tenant, 'access_requests.read'), false))))
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (r.bs_status)::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'role' is not null and jsonb_typeof(v_filters -> 'role') <> 'null' and not (jsonb_typeof(v_filters -> 'role') = 'array' and jsonb_array_length(v_filters -> 'role') = 0)) or r."role"::text = any((case when jsonb_typeof(v_filters -> 'role') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'role')) else array[v_filters ->> 'role'] end)::text[]))
        and (not (v_filters -> 'before' is not null and jsonb_typeof(v_filters -> 'before') <> 'null' and not (jsonb_typeof(v_filters -> 'before') = 'array' and jsonb_array_length(v_filters -> 'before') = 0)) or r."created_at" < (nullif(case when jsonb_typeof(v_filters -> 'before') = 'array' then v_filters #>> '{before,0}' else v_filters ->> 'before' end, ''))::timestamptz)
        and (v_after is null or (r."created_at", r."id") < ((v_after ->> 0)::timestamptz, (v_after ->> 1)::uuid))
      order by r."created_at" desc, r."id" desc
      limit v_limit + 1 offset v_offset
    ) r
  ) p;
  end if;
  if not v_paged then
    return v_items;
  end if;
  if coalesce((v_filters ->> 'total')::boolean, false) then
    select count(*) into v_total from (
      select 1 from (select q.*, case when q."ended_at" is not null then 'ended' when q."granted_at" is not null then 'granted' else coalesce(x."status", 'pending') end as bs_status from "better_supabase"."access_requests" q left join "better_supabase"."approval_requests" x on x."id" = q."approval_id") r
      where r."tenant_id" = list_access_requests.tenant
        and (r."user_id" = auth.uid() or (not coalesce(nullif(case when jsonb_typeof(v_filters -> 'mine') = 'array' then v_filters #>> '{mine,0}' else v_filters ->> 'mine' end, '') = 'true', false) and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', list_access_requests.tenant, 'access_requests.read'), false))))
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (r.bs_status)::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'role' is not null and jsonb_typeof(v_filters -> 'role') <> 'null' and not (jsonb_typeof(v_filters -> 'role') = 'array' and jsonb_array_length(v_filters -> 'role') = 0)) or r."role"::text = any((case when jsonb_typeof(v_filters -> 'role') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'role')) else array[v_filters ->> 'role'] end)::text[]))
        and (not (v_filters -> 'before' is not null and jsonb_typeof(v_filters -> 'before') <> 'null' and not (jsonb_typeof(v_filters -> 'before') = 'array' and jsonb_array_length(v_filters -> 'before') = 0)) or r."created_at" < (nullif(case when jsonb_typeof(v_filters -> 'before') = 'array' then v_filters #>> '{before,0}' else v_filters ->> 'before' end, ''))::timestamptz)
      limit v_total_cap + 1
    ) c;
  end if;
  return jsonb_build_object('items', v_items, 'hasMore', v_more, 'nextCursor', case when v_more then v_next end)
    || case when v_total is null then '{}'::jsonb
      else jsonb_build_object('total', least(v_total, v_total_cap), 'totalCapped', v_total > v_total_cap) end;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.matching_rules (
  tenant       uuid,
  subject_type text,
  trigger      text,
  subject      jsonb,
  time_zone    text  DEFAULT 'UTC'::text,
  old_subject  jsonb DEFAULT NULL::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_fields jsonb;
  v_rule "better_supabase"."automations";
  v_result jsonb;
  v_from jsonb;
  v_matches jsonb := '[]'::jsonb;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', matching_rules.tenant, 'automations.read'), false)) then
    raise exception 'You may not read this organization''s rules' using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  v_fields := "better_supabase"."rule_field_map"(matching_rules.subject_type);
  for v_rule in
    select * from "better_supabase"."automations" x
    where x."tenant_id" = matching_rules.tenant and x."subject_type" = matching_rules.subject_type
      and x."trigger" = matching_rules.trigger and x."enabled" and x."timing" is null
    order by x."rank" collate "C"
  loop
    v_result := "better_supabase"."rule_evaluate"(v_rule."conditions", matching_rules.subject, v_fields, coalesce(matching_rules.time_zone, 'UTC'), now());
    v_from := "better_supabase"."rule_from_evaluate"(v_rule."from_conditions", matching_rules.old_subject, v_fields, coalesce(matching_rules.time_zone, 'UTC'), now());
    v_result := jsonb_build_object('matched', (v_result ->> 'matched')::boolean and (v_from ->> 'matched')::boolean, 'results', (v_result -> 'results') || (v_from -> 'results'));
    if (v_result ->> 'matched')::boolean then
      v_matches := v_matches || jsonb_build_array(jsonb_build_object('rule', jsonb_build_object('id', v_rule."id", 'organizationId', v_rule."tenant_id", 'subjectType', v_rule."subject_type", 'trigger', v_rule."trigger", 'name', v_rule."name", 'description', v_rule."description", 'conditions', v_rule."conditions", 'actions', v_rule."actions", 'enabled', v_rule."enabled", 'stopProcessing', v_rule."stop_processing", 'rank', v_rule."rank", 'version', v_rule."version", 'createdBy', v_rule."created_by", 'updatedBy', v_rule."updated_by", 'createdAt', v_rule."created_at", 'updatedAt', v_rule."updated_at", 'defaultKey', v_rule."default_key", 'fromConditions', v_rule."from_conditions", 'timing', v_rule."timing", 'activatedAt', v_rule."activated_at"), 'results', v_result -> 'results'));
      exit when v_rule."stop_processing";
    end if;
  end loop;
  return v_matches;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.open_approval_link (
  token text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_link "better_supabase"."approval_links"%rowtype;
  v_req "better_supabase"."approval_requests"%rowtype;
begin
  if auth.uid() is null then
    raise exception 'sign in to open this approval link' using errcode = '28000', hint = 'APPROVAL_LINK_SIGNIN_REQUIRED';
  end if;
  select * into v_link from "better_supabase"."approval_links" x
    where x."token_hash" = encode(extensions.digest(convert_to(open_approval_link.token, 'utf8'), 'sha256'), 'hex');
  if not found then
    raise exception 'this approval link is not valid' using errcode = 'P0002', hint = 'APPROVAL_LINK_NOT_FOUND';
  end if;
  if v_link."approver" is distinct from auth.uid() then
    raise exception 'this approval link was sent to someone else' using errcode = '42501', hint = 'APPROVAL_LINK_FORBIDDEN';
  end if;
  if v_link."used_at" is not null then
    raise exception 'this approval link was already used' using errcode = 'PT409', hint = 'APPROVAL_LINK_USED';
  end if;
  if v_link."expires_at" <= now() then
    raise exception 'this approval link has expired' using errcode = '22023', hint = 'APPROVAL_LINK_EXPIRED';
  end if;
  select * into v_req from "better_supabase"."approval_requests" r where r."id" = v_link."request_id";
  if not found then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if v_req."status" <> 'pending' or v_link."version" <> encode(extensions.digest(convert_to(jsonb_build_object('status', v_req."status"::text, 'step', v_req."step", 'policy', v_req."policy", 'reason', v_req."reason", 'payload', v_req."payload", 'expiresAt', v_req."expires_at", 'fingerprint', v_req."fingerprint", 'decisions', (select count(*) from "better_supabase"."approval_decisions" x where x."request_id" = v_req."id"))::text, 'utf8'), 'sha256'), 'hex') then
    raise exception 'this approval request changed after the link was sent' using errcode = 'PT409', hint = 'APPROVAL_LINK_STALE';
  end if;
  return jsonb_build_object('request', jsonb_build_object('id', v_req."id", 'organizationId', v_req."tenant_id", 'subjectType', v_req."subject_type", 'subjectId', v_req."subject_id", 'action', v_req."action", 'status', v_req."status", 'step', v_req."step", 'steps', v_req."policy" -> 'steps', 'requestedBy', v_req."requested_by", 'reason', v_req."reason", 'payload', v_req."payload", 'expiresAt', v_req."expires_at", 'decidedAt', v_req."decided_at", 'mode', coalesce(v_req."policy" ->> 'mode', 'authorize'), 'fingerprint', v_req."fingerprint", 'consumedAt', v_req."consumed_at", 'createdAt', v_req."created_at", 'fields', jsonb_build_object('token', v_req."token", 'body', v_req."body")), 'decision', v_link."decision", 'expiresAt', v_link."expires_at", 'stepUp', jsonb_build_object('required', false, 'mfa', false, 'within', (interval '10 minutes')::text));
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.page_approvals (
  tenant  uuid,
  filters jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_variable
declare
  v_filters jsonb := coalesce(page_approvals.filters, '{}'::jsonb);
  v_read boolean := coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', page_approvals.tenant, 'approvals.read'), false);
  v_limit integer := least(greatest(coalesce((v_filters ->> 'limit')::integer, 50), 1), 200);
  v_offset integer := greatest(coalesce((v_filters ->> 'offset')::integer, 0), 0);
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
  if jsonb_typeof(v_filters) <> 'object' then
    raise exception 'filters must be an object' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  if v_filters ? 'after' and v_filters ? 'offset' then
    raise exception 'after and offset are two ways to page; pass one' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  if v_facet is not null then
    if v_facet not in ('status', 'subjectType') then
      raise exception 'facet is one of status, subjectType' using errcode = '22023', hint = 'APPROVAL_INVALID';
    end if;
    with s as (
      select (case v_facet when 'status' then (x."status")::text when 'subjectType' then (x."subject_type")::text end) as v
      from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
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
      select 1 from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
      limit v_total_cap + 1
    ) c;
    return jsonb_build_object('value', least(v_total, v_total_cap), 'exact', v_total <= v_total_cap);
  end if;
  if v_sort is not null and v_sort not in ('createdAt', 'action') then
    raise exception 'sort is one of createdAt, action' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  if v_dir is not null and v_dir not in ('asc', 'desc') then
    raise exception 'direction is asc or desc' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  if v_sort is null and coalesce(v_dir, 'desc') = 'asc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', x."id", 'organizationId', x."tenant_id", 'subjectType', x."subject_type", 'subjectId', x."subject_id", 'action', x."action", 'status', x."status", 'step', x."step", 'steps', x."policy" -> 'steps', 'requestedBy', x."requested_by", 'reason', x."reason", 'payload', x."payload", 'expiresAt', x."expires_at", 'decidedAt', x."decided_at", 'mode', coalesce(x."policy" ->> 'mode', 'authorize'), 'fingerprint', x."fingerprint", 'consumedAt', x."consumed_at", 'createdAt', x."created_at", 'fields', jsonb_build_object('token', x."token", 'body', x."body")) as j, jsonb_build_array((x."created_at")::text, (x."id")::text) as k
    from (
      select * from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
        and (v_after is null or (x."created_at" >= (v_after ->> 0)::timestamptz and ((x."created_at" > (v_after ->> 0)::timestamptz) or (x."created_at" = (v_after ->> 0)::timestamptz and x."id" < (v_after ->> 1)::uuid))))
      order by x."created_at" asc, x."id" desc
      limit v_limit + 1 offset v_offset
    ) x
  ) p;
  elsif v_sort is null and coalesce(v_dir, 'desc') = 'desc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', x."id", 'organizationId', x."tenant_id", 'subjectType', x."subject_type", 'subjectId', x."subject_id", 'action', x."action", 'status', x."status", 'step', x."step", 'steps', x."policy" -> 'steps', 'requestedBy', x."requested_by", 'reason', x."reason", 'payload', x."payload", 'expiresAt', x."expires_at", 'decidedAt', x."decided_at", 'mode', coalesce(x."policy" ->> 'mode', 'authorize'), 'fingerprint', x."fingerprint", 'consumedAt', x."consumed_at", 'createdAt', x."created_at", 'fields', jsonb_build_object('token', x."token", 'body', x."body")) as j, jsonb_build_array((x."created_at")::text, (x."id")::text) as k
    from (
      select * from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
        and (v_after is null or (x."created_at", x."id") < ((v_after ->> 0)::timestamptz, (v_after ->> 1)::uuid))
      order by x."created_at" desc, x."id" desc
      limit v_limit + 1 offset v_offset
    ) x
  ) p;
  elsif v_sort = 'createdAt' and coalesce(v_dir, 'desc') = 'asc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', x."id", 'organizationId', x."tenant_id", 'subjectType', x."subject_type", 'subjectId', x."subject_id", 'action', x."action", 'status', x."status", 'step', x."step", 'steps', x."policy" -> 'steps', 'requestedBy', x."requested_by", 'reason', x."reason", 'payload', x."payload", 'expiresAt', x."expires_at", 'decidedAt', x."decided_at", 'mode', coalesce(x."policy" ->> 'mode', 'authorize'), 'fingerprint', x."fingerprint", 'consumedAt', x."consumed_at", 'createdAt', x."created_at", 'fields', jsonb_build_object('token', x."token", 'body', x."body")) as j, jsonb_build_array((x."created_at")::text, (x."id")::text) as k
    from (
      select * from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
        and (v_after is null or (x."created_at" >= (v_after ->> 0)::timestamptz and ((x."created_at" > (v_after ->> 0)::timestamptz) or (x."created_at" = (v_after ->> 0)::timestamptz and x."id" < (v_after ->> 1)::uuid))))
      order by x."created_at" asc, x."id" desc
      limit v_limit + 1 offset v_offset
    ) x
  ) p;
  elsif v_sort = 'createdAt' and coalesce(v_dir, 'desc') = 'desc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', x."id", 'organizationId', x."tenant_id", 'subjectType', x."subject_type", 'subjectId', x."subject_id", 'action', x."action", 'status', x."status", 'step', x."step", 'steps', x."policy" -> 'steps', 'requestedBy', x."requested_by", 'reason', x."reason", 'payload', x."payload", 'expiresAt', x."expires_at", 'decidedAt', x."decided_at", 'mode', coalesce(x."policy" ->> 'mode', 'authorize'), 'fingerprint', x."fingerprint", 'consumedAt', x."consumed_at", 'createdAt', x."created_at", 'fields', jsonb_build_object('token', x."token", 'body', x."body")) as j, jsonb_build_array((x."created_at")::text, (x."id")::text) as k
    from (
      select * from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
        and (v_after is null or (x."created_at", x."id") < ((v_after ->> 0)::timestamptz, (v_after ->> 1)::uuid))
      order by x."created_at" desc, x."id" desc
      limit v_limit + 1 offset v_offset
    ) x
  ) p;
  elsif v_sort = 'action' and coalesce(v_dir, 'asc') = 'asc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', x."id", 'organizationId', x."tenant_id", 'subjectType', x."subject_type", 'subjectId', x."subject_id", 'action', x."action", 'status', x."status", 'step', x."step", 'steps', x."policy" -> 'steps', 'requestedBy', x."requested_by", 'reason', x."reason", 'payload', x."payload", 'expiresAt', x."expires_at", 'decidedAt', x."decided_at", 'mode', coalesce(x."policy" ->> 'mode', 'authorize'), 'fingerprint', x."fingerprint", 'consumedAt', x."consumed_at", 'createdAt', x."created_at", 'fields', jsonb_build_object('token', x."token", 'body', x."body")) as j, jsonb_build_array((x."action")::text, (x."id")::text) as k
    from (
      select * from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
        and (v_after is null or (x."action" >= (v_after ->> 0)::text and ((x."action" > (v_after ->> 0)::text) or (x."action" = (v_after ->> 0)::text and x."id" < (v_after ->> 1)::uuid))))
      order by x."action" asc, x."id" desc
      limit v_limit + 1 offset v_offset
    ) x
  ) p;
  elsif v_sort = 'action' and coalesce(v_dir, 'asc') = 'desc' then
    if v_after is not null and (jsonb_typeof(v_after) <> 'array' or jsonb_array_length(v_after) <> 2) then
    raise exception 'after is the nextCursor of the previous page' using errcode = '22023', hint = 'APPROVAL_INVALID';
  end if;
  select coalesce(jsonb_agg(p.j order by p.n) filter (where p.n <= v_limit), '[]'::jsonb),
    count(*) > v_limit,
    (array_agg(p.k order by p.n) filter (where p.n = v_limit))[1]
  into v_items, v_more, v_next
  from (
    select row_number() over () as n, jsonb_build_object('id', x."id", 'organizationId', x."tenant_id", 'subjectType', x."subject_type", 'subjectId', x."subject_id", 'action', x."action", 'status', x."status", 'step', x."step", 'steps', x."policy" -> 'steps', 'requestedBy', x."requested_by", 'reason', x."reason", 'payload', x."payload", 'expiresAt', x."expires_at", 'decidedAt', x."decided_at", 'mode', coalesce(x."policy" ->> 'mode', 'authorize'), 'fingerprint', x."fingerprint", 'consumedAt', x."consumed_at", 'createdAt', x."created_at", 'fields', jsonb_build_object('token', x."token", 'body', x."body")) as j, jsonb_build_array((x."action")::text, (x."id")::text) as k
    from (
      select * from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
        and (v_after is null or (x."action", x."id") < ((v_after ->> 0)::text, (v_after ->> 1)::uuid))
      order by x."action" desc, x."id" desc
      limit v_limit + 1 offset v_offset
    ) x
  ) p;
  end if;
  if not v_paged then
    return v_items;
  end if;
  if coalesce((v_filters ->> 'total')::boolean, false) then
    select count(*) into v_total from (
      select 1 from "better_supabase"."approval_requests" x
      where x."tenant_id" = page_approvals.tenant
        and (not (v_filters -> 'status' is not null and jsonb_typeof(v_filters -> 'status') <> 'null' and not (jsonb_typeof(v_filters -> 'status') = 'array' and jsonb_array_length(v_filters -> 'status') = 0)) or (x."status")::text = any((case when jsonb_typeof(v_filters -> 'status') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'status')) else array[v_filters ->> 'status'] end)::text[]))
        and (not (v_filters -> 'subjectType' is not null and jsonb_typeof(v_filters -> 'subjectType') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectType') = 'array' and jsonb_array_length(v_filters -> 'subjectType') = 0)) or (x."subject_type")::text = any((case when jsonb_typeof(v_filters -> 'subjectType') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectType')) else array[v_filters ->> 'subjectType'] end)::text[]))
        and (not (v_filters -> 'subjectId' is not null and jsonb_typeof(v_filters -> 'subjectId') <> 'null' and not (jsonb_typeof(v_filters -> 'subjectId') = 'array' and jsonb_array_length(v_filters -> 'subjectId') = 0)) or (x."subject_id")::text = any((case when jsonb_typeof(v_filters -> 'subjectId') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'subjectId')) else array[v_filters ->> 'subjectId'] end)::text[]))
        and (not (v_filters -> 'action' is not null and jsonb_typeof(v_filters -> 'action') <> 'null' and not (jsonb_typeof(v_filters -> 'action') = 'array' and jsonb_array_length(v_filters -> 'action') = 0)) or (x."action")::text = any((case when jsonb_typeof(v_filters -> 'action') = 'array' then array(select jsonb_array_elements_text(v_filters -> 'action')) else array[v_filters ->> 'action'] end)::text[]))
        and case when coalesce(nullif(case when jsonb_typeof(v_filters -> 'assigned') = 'array' then v_filters #>> '{assigned,0}' else v_filters ->> 'assigned' end, '') = 'true', false) then x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant))
        else x."requested_by" = auth.uid() or (v_read and (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (not x."subject_type" in ('support_request') and (x."subject_type" = 'access_request' or true)))) or x."id" in (select "better_supabase"."approval_eligible_ids"(page_approvals.tenant)) end
      limit v_total_cap + 1
    ) c;
  end if;
  return jsonb_build_object('items', v_items, 'hasMore', v_more, 'nextCursor', case when v_more then v_next end)
    || case when v_total is null then '{}'::jsonb
      else jsonb_build_object('total', least(v_total, v_total_cap), 'totalCapped', v_total > v_total_cap) end;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.page_support_sessions (
  filters jsonb DEFAULT '{}'::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_variable
declare
  v_filters jsonb := coalesce(page_support_sessions.filters, '{}'::jsonb);
  v_limit integer := least(greatest(coalesce((v_filters ->> 'limit')::integer, 50), 1), 200);
  v_offset integer := greatest(coalesce((v_filters ->> 'offset')::integer, 0), 0);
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
  if v_filters ? 'after' and v_filters ? 'offset' then
    raise exception 'after and offset are two ways to page; pass one' using errcode = '22023', hint = 'IMPERSONATION_INVALID';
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
      limit v_limit + 1 offset v_offset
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
      limit v_limit + 1 offset v_offset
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
      limit v_limit + 1 offset v_offset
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
      limit v_limit + 1 offset v_offset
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
      limit v_limit + 1 offset v_offset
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
      limit v_limit + 1 offset v_offset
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
$function$;

CREATE OR REPLACE FUNCTION better_supabase.preview_rule (
  tenant    uuid,
  rule      jsonb,
  items     jsonb,
  time_zone text                     DEFAULT 'UTC'::text,
  at        timestamp with time zone DEFAULT now()
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_rule "better_supabase"."automations";
  v_subject_type text;
  v_conditions jsonb;
  v_from jsonb;
  v_timing jsonb;
  v_since timestamptz;
  v_fields jsonb;
  v_item jsonb;
  v_result jsonb;
  v_transition jsonb;
  v_due timestamptz;
  v_key text;
  v_status text;
  v_out jsonb := '[]'::jsonb;
  v_zone text := coalesce(preview_rule.time_zone, 'UTC');
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', preview_rule.tenant, 'automations.read'), false)) then
    raise exception 'You may not read this organization''s rules' using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  if jsonb_typeof(preview_rule.rule) is distinct from 'object' or jsonb_typeof(preview_rule.items) is distinct from 'array' then
    raise exception 'rule must be an object and items an array of { id, subject }' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  if preview_rule.rule ? 'id' then
    select * into v_rule from "better_supabase"."automations" x where x."id" = (preview_rule.rule ->> 'id')::uuid and x."tenant_id" = preview_rule.tenant;
    if v_rule."id" is null then
      raise exception 'No rule in this organization has this id' using errcode = 'P0002', hint = 'AUTOMATION_NOT_FOUND';
    end if;
    v_subject_type := v_rule."subject_type";
    v_conditions := v_rule."conditions";
    v_from := v_rule."from_conditions";
    v_timing := v_rule."timing";
    v_since := case when v_rule."enabled" then v_rule."activated_at" end;
  else
    v_subject_type := preview_rule.rule ->> 'subjectType';
    v_conditions := coalesce(preview_rule.rule -> 'conditions', '{"id": "root", "type": "group", "combinator": "and", "rules": []}'::jsonb);
    v_from := nullif(preview_rule.rule -> 'fromConditions', 'null'::jsonb);
    v_timing := nullif(preview_rule.rule -> 'timing', 'null'::jsonb);
  end if;
  v_fields := "better_supabase"."rule_field_map"(v_subject_type);
  if v_fields = '{}'::jsonb then
    raise exception 'No rule fields for %; sync them first', v_subject_type using errcode = '22023', hint = 'RULE_SUBJECT_UNKNOWN';
  end if;
  perform "better_supabase"."rule_check"(v_conditions, v_fields, 1);
  if v_from is not null then
    perform "better_supabase"."rule_check"(v_from, v_fields, 1);
  end if;
  v_since := greatest(
    coalesce(v_since, preview_rule.at),
    preview_rule.at - make_interval(mins => coalesce((v_timing ->> 'catchUpMinutes')::integer, 1440))
  );
  for v_item in select x.value from jsonb_array_elements(preview_rule.items) x loop
    v_result := "better_supabase"."rule_evaluate"(v_conditions, v_item -> 'subject', v_fields, v_zone, preview_rule.at);
    v_transition := "better_supabase"."rule_from_evaluate"(v_from, v_item -> 'previous', v_fields, v_zone, preview_rule.at);
    v_due := null;
    v_key := null;
    if v_timing is null then
      v_status := case when (v_result ->> 'matched')::boolean and (v_transition ->> 'matched')::boolean then 'fires' else 'no_match' end;
    else
      v_due := "better_supabase"."rule_due"(v_timing, v_item -> 'subject', v_fields, v_zone);
      if v_due is not null then
        v_key := to_char(v_due at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
      end if;
      v_status := case
        when v_due is null then 'no_date'
        when not (v_result ->> 'matched')::boolean then 'no_match'
        when v_rule."id" is not null and exists (
          select 1 from "better_supabase"."automation_occurrences" y
          where y."rule_id" = v_rule."id" and y."subject_id" = v_item ->> 'id' and y."occurrence" = v_key
        ) then 'fired'
        when v_due <= v_since then 'expired'
        when v_due > preview_rule.at then 'scheduled'
        else 'fires'
      end;
    end if;
    v_out := v_out || jsonb_build_array(jsonb_build_object(
      'subjectId', v_item ->> 'id',
      'status', v_status,
      'due', v_due,
      'occurrence', v_key,
      'results', (v_result -> 'results') || (v_transition -> 'results')
    ));
  end loop;
  return v_out;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.purge_team (
  team uuid
)
  RETURNS boolean
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_tenant uuid;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select "tenant_id" into v_tenant from "better_supabase"."teams" where "id" = purge_team.team;
  if not found then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.read'), false)) then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.manage'), false)) then
    raise exception 'not allowed to manage teams' using errcode = '42501', hint = 'TEAM_FORBIDDEN';
  end if;
  delete from "better_supabase"."teams" where "id" = purge_team.team;
  perform better_supabase.audit_event(
    event_type => 'team.purged',
    category => 'membership',
    target_type => 'team',
    record_id => (purge_team.team)::text,
    tenant => (v_tenant)::uuid,
    metadata => jsonb_build_object('organizationId', v_tenant, 'id', purge_team.team)
  );
  return true;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rank_rule (
  id   uuid,
  rank text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_row "better_supabase"."automations";
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select * into v_row from "better_supabase"."automations" x where x."id" = rank_rule.id for update;
  if v_row."id" is null or not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.read'), false)) then
    raise exception 'No rule you can read has this id' using errcode = 'P0002', hint = 'AUTOMATION_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (case when v_row."enabled" then coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.publish'), false) else coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.write'), false) end)) then
    raise exception 'You need % to move this rule', case when v_row."enabled" then '''automations.publish''' else '''automations.write''' end using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  if rank_rule.rank is null or rank_rule.rank !~ '^[0-9A-Za-z]*[1-9A-Za-z]$' then
    raise exception 'rank must be a key from rankBetween' using errcode = '22023', hint = 'AUTOMATION_RANK_INVALID';
  end if;
  update "better_supabase"."automations" x set "rank" = rank_rule.rank, "updated_at" = now()
  where x."id" = v_row."id" returning * into v_row;
  return jsonb_build_object('id', v_row."id", 'organizationId', v_row."tenant_id", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'name', v_row."name", 'description', v_row."description", 'conditions', v_row."conditions", 'actions', v_row."actions", 'enabled', v_row."enabled", 'stopProcessing', v_row."stop_processing", 'rank', v_row."rank", 'version', v_row."version", 'createdBy', v_row."created_by", 'updatedBy', v_row."updated_by", 'createdAt', v_row."created_at", 'updatedAt', v_row."updated_at", 'defaultKey', v_row."default_key", 'fromConditions', v_row."from_conditions", 'timing', v_row."timing", 'activatedAt', v_row."activated_at");
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.record_approval_created (
  request_id   uuid,
  item_key     text,
  created_type text,
  created_id   text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_column
declare
  v_req "better_supabase"."approval_requests"%rowtype;
  v_item "better_supabase"."approval_items"%rowtype;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select * into v_req from "better_supabase"."approval_requests" r where r."id" = record_approval_created.request_id;
  if not found then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or ((coalesce(coalesce(better_supabase.can('tenant', v_req."tenant_id", 'approvals.read'), false), false) and not v_req."subject_type" in ('support_request')) or coalesce(v_req."requested_by" = auth.uid(), false) or coalesce("better_supabase"."approval_eligible"(v_req), false))) then
    raise exception 'approval request not found' using errcode = 'P0002', hint = 'APPROVAL_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(v_req."requested_by" = auth.uid(), false) or coalesce(better_supabase.can('tenant', v_req."tenant_id", 'approvals.manage'), false)) then
    raise exception 'only the requester or a manager records what an item created' using errcode = '42501', hint = 'APPROVAL_FORBIDDEN';
  end if;
  if nullif(btrim(record_approval_created.created_type), '') is null or nullif(btrim(record_approval_created.created_id), '') is null then
    raise exception 'created_type and created_id are required' using errcode = '22023', hint = 'APPROVAL_ITEMS_INVALID';
  end if;
  select * into v_item from "better_supabase"."approval_items" x
  where x."request_id" = v_req."id" and x."key" = record_approval_created.item_key for update;
  if not found then
    raise exception 'this request has no such item' using errcode = 'P0002', hint = 'APPROVAL_ITEM_NOT_FOUND';
  end if;
  if v_item."status" <> 'approved' then
    raise exception 'only an approved item records what it created' using errcode = '22023', hint = 'APPROVAL_ITEM_CLOSED';
  end if;
  if v_item."created_type" is not null then
    raise exception 'this item already recorded what it created' using errcode = '23505', hint = 'APPROVAL_ITEM_RECORDED';
  end if;
  update "better_supabase"."approval_items" x set "created_type" = record_approval_created.created_type, "created_id" = record_approval_created.created_id
  where x."id" = v_item."id" returning * into v_item;
  return jsonb_build_object('id', v_item."id", 'key', v_item."key", 'label', v_item."label", 'payload', v_item."payload", 'permission', v_item."permission", 'dependsOn', to_jsonb(v_item."depends_on"), 'status', v_item."status", 'createdType', v_item."created_type", 'createdId', v_item."created_id", 'decidedBy', v_item."decided_by", 'decidedAt', v_item."decided_at", 'createdAt', v_item."created_at");
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.reset_default_rule (
  id uuid
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_row "better_supabase"."automations";
  v_default "better_supabase"."automation_defaults";
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select * into v_row from "better_supabase"."automations" x where x."id" = reset_default_rule.id for update;
  if v_row."id" is null or not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.read'), false)) then
    raise exception 'No rule you can read has this id' using errcode = 'P0002', hint = 'AUTOMATION_NOT_FOUND';
  end if;
  select * into v_default from "better_supabase"."automation_defaults" x where x."key" = v_row."default_key";
  if v_default."key" is null then
    raise exception 'No block ships this rule' using errcode = '22023', hint = 'AUTOMATION_NOT_DEFAULT';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (case when (v_row."enabled" or v_default."enabled") then coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.publish'), false) else coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.write'), false) end)) then
    raise exception 'You need % to reset this rule', case when (v_row."enabled" or v_default."enabled") then '''automations.publish''' else '''automations.write''' end using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  update "better_supabase"."automations" x set
    "trigger" = v_default."trigger",
    "name" = v_default."name",
    "description" = v_default."description",
    "conditions" = v_default."conditions",
    "actions" = v_default."actions",
    "enabled" = v_default."enabled",
    "stop_processing" = false,
    "version" = x."version" + 1,
    "updated_by" = auth.uid(),
    "updated_at" = now()
  where x."id" = v_row."id"
  returning * into v_row;
  insert into "better_supabase"."automation_versions" ("rule_id", "version", "tenant_id", "name", "conditions", "actions", "saved_by")
  values (v_row."id", v_row."version", v_row."tenant_id", v_row."name", v_row."conditions", v_row."actions", auth.uid())
  on conflict do nothing;
  perform better_supabase.audit_event(
    event_type => 'automation.updated',
    category => 'configuration',
    target_type => 'rule',
    record_id => v_row."id"::text,
    target_label => v_row."name",
    tenant => (v_row."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_row."tenant_id"::text, 'ruleId', v_row."id"::text, 'name', v_row."name", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'version', v_row."version"),
    actor_id => auth.uid()
  );
  return jsonb_build_object('id', v_row."id", 'organizationId', v_row."tenant_id", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'name', v_row."name", 'description', v_row."description", 'conditions', v_row."conditions", 'actions', v_row."actions", 'enabled', v_row."enabled", 'stopProcessing', v_row."stop_processing", 'rank', v_row."rank", 'version', v_row."version", 'createdBy', v_row."created_by", 'updatedBy', v_row."updated_by", 'createdAt', v_row."created_at", 'updatedAt', v_row."updated_at", 'defaultKey', v_row."default_key", 'fromConditions', v_row."from_conditions", 'timing', v_row."timing", 'activatedAt', v_row."activated_at");
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rule_bounds (
  kind      text,
  value     jsonb,
  time_zone text,
  now       timestamp with time zone
)
  RETURNS timestamp WITHOUT time zone[]
  LANGUAGE plpgsql
  STABLE
  SET search_path TO ''
  AS $function$
declare
  v_value jsonb := case when jsonb_typeof(value) = 'string' then "better_supabase"."rule_token"(value #>> '{}') else value end;
  v_day date;
  v_offset integer;
  v_time time;
  v_from timestamp;
  v_to timestamp;
  v_wall timestamp;
begin
  if v_value is null then
    return null;
  end if;
  if v_value -> 'relative' ->> 'unit' in ('hour', 'minute') then
    v_offset := (v_value -> 'relative' ->> 'offset')::integer;
    v_wall := date_trunc('minute', (rule_bounds.now at time zone rule_bounds.time_zone)
      + case v_value -> 'relative' ->> 'unit' when 'hour' then make_interval(hours => v_offset) else make_interval(mins => v_offset) end);
    if kind = 'date' then
      return array[v_wall::date::timestamp, (v_wall::date + 1)::timestamp];
    end if;
    if kind = 'timestamp' then
      return array[v_wall, v_wall + interval '1 minute'];
    end if;
    return array[
      (v_wall at time zone rule_bounds.time_zone) at time zone 'UTC',
      ((v_wall + interval '1 minute') at time zone rule_bounds.time_zone) at time zone 'UTC'
    ];
  end if;
  value := v_value;
  if jsonb_typeof(value -> 'relative') = 'object' then
    v_day := (rule_bounds.now at time zone rule_bounds.time_zone)::date;
    v_offset := coalesce((value -> 'relative' ->> 'offset')::integer, 0);
    v_day := (v_day + case value -> 'relative' ->> 'unit'
      when 'day' then make_interval(days => v_offset)
      when 'week' then make_interval(weeks => v_offset)
      when 'month' then make_interval(months => v_offset)
      else make_interval(years => v_offset)
    end)::date;
  else
    v_day := (value ->> 'date')::date;
  end if;
  if kind = 'date' then
    return array[v_day::timestamp, (v_day + 1)::timestamp];
  end if;
  v_time := (value ->> 'time')::time;
  v_from := v_day + coalesce(v_time, time '00:00');
  v_to := case when v_time is null then v_from + interval '1 day' else v_from + interval '1 minute' end;
  if kind = 'timestamp' then
    return array[v_from, v_to];
  end if;
  return array[
    (v_from at time zone rule_bounds.time_zone) at time zone 'UTC',
    (v_to at time zone rule_bounds.time_zone) at time zone 'UTC'
  ];
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rule_check (
  node   jsonb,
  fields jsonb,
  depth  integer DEFAULT 1
)
  RETURNS integer
  LANGUAGE plpgsql
  IMMUTABLE
  SET search_path TO ''
  AS $function$
declare
  v_operators constant jsonb := '{"text":{"contains":"one","not_contains":"one","starts_with":"one","ends_with":"one","is":"one","is_not":"one","empty":"none","not_empty":"none"},"number":{"eq":"one","neq":"one","gt":"one","gte":"one","lt":"one","lte":"one","between":"range","not_between":"range","empty":"none","not_empty":"none"},"date":{"is":"one","is_not":"one","is_before":"one","is_after":"one","is_on_or_before":"one","is_on_or_after":"one","between":"range","not_between":"range","empty":"none","not_empty":"none"},"select":{"is":"one","is_not":"one","is_any_of":"many","is_none_of":"many","empty":"none","not_empty":"none"},"relation":{"is":"one","is_not":"one","is_any_of":"many","is_none_of":"many","empty":"none","not_empty":"none"},"multiselect":{"has_any_of":"many","has_all_of":"many","has_none_of":"many","empty":"none","not_empty":"none"},"boolean":{"is":"one","is_not":"one","empty":"none","not_empty":"none"}}'::jsonb;
  v_field jsonb;
  v_path text;
  v_operator text;
  v_arity text;
  v_count integer := 0;
  v_child jsonb;
begin
  if jsonb_typeof(node) is distinct from 'object' or jsonb_typeof(node -> 'id') is distinct from 'string'
    or length(node ->> 'id') not between 1 and 64 then
    raise exception 'Every condition and group needs an id' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  if node ->> 'type' = 'rule' then
    if jsonb_typeof(node -> 'path') is distinct from 'array' or jsonb_array_length(node -> 'path') = 0 then
      raise exception 'A condition needs a field path' using errcode = '22023', hint = 'AUTOMATION_INVALID';
    end if;
    v_operator := coalesce(node ->> 'operator', '');
    if v_operator = '' then
      return 0;
    end if;
    select string_agg(p.value, '.' order by p.n) into v_path
    from jsonb_array_elements_text(node -> 'path') with ordinality p(value, n);
    v_field := fields -> v_path;
    if v_field is null then
      raise exception 'No rule field %', v_path using errcode = '22023', hint = 'RULE_FIELD_UNKNOWN';
    end if;
    v_arity := v_operators -> (v_field ->> 'type') ->> v_operator;
    if v_arity is null or (jsonb_typeof(v_field -> 'operators') = 'array' and not (v_field -> 'operators') ? v_operator) then
      raise exception 'The field % has no operator %', v_path, v_operator using errcode = '22023', hint = 'RULE_OPERATOR_INVALID';
    end if;
    if (v_arity = 'one' and coalesce(jsonb_typeof(node -> 'value'), 'null') = 'null')
      or (v_arity = 'one' and v_field ->> 'type' = 'date' and not (jsonb_typeof(node -> 'value') = 'object' or (jsonb_typeof(node -> 'value') = 'string' and "better_supabase"."rule_token"(node ->> 'value') is not null)))
      or (v_arity = 'range' and v_field ->> 'type' = 'date' and exists (select 1 from jsonb_array_elements(node -> 'value') b where jsonb_typeof(b.value) = 'string' and "better_supabase"."rule_token"(b.value #>> '{}') is null))
      or (v_arity = 'many' and (jsonb_typeof(node -> 'value') is distinct from 'array' or jsonb_array_length(node -> 'value') not between 1 and 100))
      or (v_arity = 'range' and (jsonb_typeof(node -> 'value') is distinct from 'array' or jsonb_array_length(node -> 'value') <> 2)) then
      raise exception 'The condition on % has no valid value for %', v_path, v_operator using errcode = '22023', hint = 'RULE_VALUE_INVALID';
    end if;
    if (node -> 'value') is not null and v_arity <> 'none' and length((node -> 'value')::text) > 10000 then
      raise exception 'The value for % is too long', v_path using errcode = '22023', hint = 'RULE_VALUE_INVALID';
    end if;
    return 1;
  end if;
  if node ->> 'type' is distinct from 'group' or coalesce(node ->> 'combinator', '') not in ('and', 'or')
    or jsonb_typeof(node -> 'rules') is distinct from 'array' then
    raise exception 'A group needs a combinator (and, or) and a list of rules' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  if depth > 4 then
    raise exception 'Groups nest at most 4 deep' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  for v_child in select x.value from jsonb_array_elements(node -> 'rules') x loop
    v_count := v_count + "better_supabase"."rule_check"(v_child, fields, depth + 1);
  end loop;
  if v_count > 50 then
    raise exception 'A rule holds at most 50 conditions' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  return v_count;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rule_date (
  kind      text,
  operator  text,
  operand   jsonb,
  value     jsonb,
  time_zone text,
  now       timestamp with time zone
)
  RETURNS boolean
  LANGUAGE plpgsql
  STABLE
  SET search_path TO ''
  AS $function$
declare
  v_at timestamp := "better_supabase"."rule_moment"(kind, value);
  v_bounds timestamp[];
begin
  if v_at is null then
    return null;
  end if;
  if operator = 'between' then
    return v_at >= ("better_supabase"."rule_bounds"(kind, operand -> 0, time_zone, now))[1]
      and v_at < ("better_supabase"."rule_bounds"(kind, operand -> 1, time_zone, now))[2];
  end if;
  v_bounds := "better_supabase"."rule_bounds"(kind, operand, time_zone, now);
  if v_bounds is null then
    return null;
  end if;
  case operator
    when 'is' then return v_at >= v_bounds[1] and v_at < v_bounds[2];
    when 'is_before' then return v_at < v_bounds[1];
    when 'is_after' then return v_at >= v_bounds[2];
    when 'is_on_or_before' then return v_at < v_bounds[2];
    when 'is_on_or_after' then return v_at >= v_bounds[1];
  end case;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rule_due (
  timing    jsonb,
  subject   jsonb,
  fields    jsonb,
  time_zone text  DEFAULT 'UTC'::text
)
  RETURNS timestamp WITH time zone
  LANGUAGE plpgsql
  STABLE
  SET search_path TO ''
  AS $function$
declare
  v_field jsonb := fields -> (timing ->> 'field');
  v_text text;
  v_base timestamptz;
  v_offset integer := (timing ->> 'offset')::integer;
begin
  if v_field is null then
    return null;
  end if;
  v_text := "better_supabase"."rule_text"(subject #> string_to_array(v_field ->> 'column', '.'));
  if v_text is null or v_text = '' then
    return null;
  end if;
  v_base := case coalesce(v_field ->> 'columnType', 'timestamptz')
    when 'date' then left(v_text, 10)::date::timestamp at time zone time_zone
    when 'timestamp' then v_text::timestamp at time zone time_zone
    else v_text::timestamptz
  end;
  return case timing ->> 'unit'
    when 'minute' then v_base + make_interval(mins => v_offset)
    when 'hour' then v_base + make_interval(hours => v_offset)
    when 'day' then ((v_base at time zone time_zone) + make_interval(days => v_offset)) at time zone time_zone
    when 'week' then ((v_base at time zone time_zone) + make_interval(weeks => v_offset)) at time zone time_zone
    when 'month' then ((v_base at time zone time_zone) + make_interval(months => v_offset)) at time zone time_zone
  end;
exception when others then
  return null;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rule_from_evaluate (
  from_conditions jsonb,
  old_subject     jsonb,
  fields          jsonb,
  time_zone       text                     DEFAULT 'UTC'::text,
  now             timestamp with time zone DEFAULT now()
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SET search_path TO ''
  AS $function$
declare
  v_eval jsonb;
begin
  if from_conditions is null or jsonb_typeof(from_conditions) = 'null' then
    return jsonb_build_object('matched', true, 'results', '{}'::jsonb);
  end if;
  if old_subject is null or jsonb_typeof(old_subject) = 'null' then
    return jsonb_build_object('matched', false, 'results', '{}'::jsonb);
  end if;
  v_eval := "better_supabase"."rule_evaluate"(from_conditions, old_subject, fields, time_zone, now);
  return jsonb_build_object(
    'matched', (v_eval ->> 'matched')::boolean,
    'results', coalesce((select jsonb_object_agg('from:' || e.key, e.value) from jsonb_each(v_eval -> 'results') e), '{}'::jsonb)
  );
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rule_get (
  id uuid
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_row "better_supabase"."automations";
begin
  select * into v_row from "better_supabase"."automations" x where x."id" = rule_get.id;
  if v_row."id" is null or not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.read'), false)) then
    return null;
  end if;
  return jsonb_build_object('id', v_row."id", 'organizationId', v_row."tenant_id", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'name', v_row."name", 'description', v_row."description", 'conditions', v_row."conditions", 'actions', v_row."actions", 'enabled', v_row."enabled", 'stopProcessing', v_row."stop_processing", 'rank', v_row."rank", 'version', v_row."version", 'createdBy', v_row."created_by", 'updatedBy', v_row."updated_by", 'createdAt', v_row."created_at", 'updatedAt', v_row."updated_at", 'defaultKey', v_row."default_key", 'fromConditions', v_row."from_conditions", 'timing', v_row."timing", 'activatedAt', v_row."activated_at");
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rule_token (
  token text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  IMMUTABLE
  SET search_path TO ''
  AS $function$
declare
  v_match text[] := regexp_match(trim(token), '^(today|now)(?:([+-])([0-9]{1,6})(d|w|mo|y|h|min))?$');
  v_unit text;
begin
  if v_match is null then
    return null;
  end if;
  if v_match[2] is null then
    return jsonb_build_object('relative', jsonb_build_object('unit', case v_match[1] when 'today' then 'day' else 'minute' end, 'offset', 0));
  end if;
  v_unit := case
    when v_match[1] = 'today' and v_match[4] = 'd' then 'day'
    when v_match[1] = 'today' and v_match[4] = 'w' then 'week'
    when v_match[1] = 'today' and v_match[4] = 'mo' then 'month'
    when v_match[1] = 'today' and v_match[4] = 'y' then 'year'
    when v_match[1] = 'now' and v_match[4] = 'h' then 'hour'
    when v_match[1] = 'now' and v_match[4] = 'min' then 'minute'
  end;
  if v_unit is null then
    return null;
  end if;
  return jsonb_build_object('relative', jsonb_build_object('unit', v_unit, 'offset', (case v_match[2] when '-' then -1 else 1 end) * v_match[3]::integer));
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.rules_list (
  tenant       uuid,
  subject_type text    DEFAULT NULL::text,
  trigger      text    DEFAULT NULL::text,
  enabled      boolean DEFAULT NULL::boolean
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', rules_list.tenant, 'automations.read'), false)) then
    raise exception 'You may not read this organization''s rules' using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  perform "better_supabase"."install_default_rules"(rules_list.tenant);
  return (
    select coalesce(jsonb_agg(jsonb_build_object('id', x."id", 'organizationId', x."tenant_id", 'subjectType', x."subject_type", 'trigger', x."trigger", 'name', x."name", 'description', x."description", 'conditions', x."conditions", 'actions', x."actions", 'enabled', x."enabled", 'stopProcessing', x."stop_processing", 'rank', x."rank", 'version', x."version", 'createdBy', x."created_by", 'updatedBy', x."updated_by", 'createdAt', x."created_at", 'updatedAt', x."updated_at", 'defaultKey', x."default_key", 'fromConditions', x."from_conditions", 'timing', x."timing", 'activatedAt', x."activated_at") order by x."subject_type", x."trigger", x."rank" collate "C"), '[]'::jsonb)
    from "better_supabase"."automations" x
    where x."tenant_id" = rules_list.tenant
      and (rules_list.subject_type is null or x."subject_type" = rules_list.subject_type)
      and (rules_list.trigger is null or x."trigger" = rules_list.trigger)
      and (rules_list.enabled is null or x."enabled" = rules_list.enabled)
  );
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.run_rules (
  tenant       uuid,
  subject_type text,
  trigger      text,
  subject_id   text,
  subject      jsonb,
  time_zone    text  DEFAULT 'UTC'::text,
  old_subject  jsonb DEFAULT NULL::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_fields jsonb;
  v_rule "better_supabase"."automations";
  v_result jsonb;
  v_from jsonb;
  v_matches jsonb := '[]'::jsonb;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')) then
    raise exception 'Only the service role runs rules' using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  perform "better_supabase"."install_default_rules"(run_rules.tenant);
  v_fields := "better_supabase"."rule_field_map"(run_rules.subject_type);
  for v_rule in
    select * from "better_supabase"."automations" x
    where x."tenant_id" = run_rules.tenant
      and (run_rules.subject_type is null or x."subject_type" = run_rules.subject_type)
      and x."trigger" = run_rules.trigger and x."enabled" and x."timing" is null
    order by x."rank" collate "C"
  loop
    if run_rules.subject_type is null then
      v_fields := "better_supabase"."rule_field_map"(v_rule."subject_type");
    end if;
    v_result := "better_supabase"."rule_evaluate"(v_rule."conditions", run_rules.subject, v_fields, coalesce(run_rules.time_zone, 'UTC'), now());
    v_from := "better_supabase"."rule_from_evaluate"(v_rule."from_conditions", run_rules.old_subject, v_fields, coalesce(run_rules.time_zone, 'UTC'), now());
    v_result := jsonb_build_object('matched', (v_result ->> 'matched')::boolean and (v_from ->> 'matched')::boolean, 'results', (v_result -> 'results') || (v_from -> 'results'));
    perform "better_supabase"."record_rule_evaluation"(v_rule."id", run_rules.subject_id, (v_result ->> 'matched')::boolean, v_result -> 'results', 'live');
    if (v_result ->> 'matched')::boolean then
      v_matches := v_matches || jsonb_build_array(jsonb_build_object('rule', jsonb_build_object('id', v_rule."id", 'organizationId', v_rule."tenant_id", 'subjectType', v_rule."subject_type", 'trigger', v_rule."trigger", 'name', v_rule."name", 'description', v_rule."description", 'conditions', v_rule."conditions", 'actions', v_rule."actions", 'enabled', v_rule."enabled", 'stopProcessing', v_rule."stop_processing", 'rank', v_rule."rank", 'version', v_rule."version", 'createdBy', v_rule."created_by", 'updatedBy', v_rule."updated_by", 'createdAt', v_rule."created_at", 'updatedAt', v_rule."updated_at", 'defaultKey', v_rule."default_key", 'fromConditions', v_rule."from_conditions", 'timing', v_rule."timing", 'activatedAt', v_rule."activated_at"), 'results', v_result -> 'results'));
      exit when v_rule."stop_processing";
    end if;
  end loop;
  return v_matches;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.run_timed_rule (
  rule      uuid,
  items     jsonb,
  time_zone text                     DEFAULT 'UTC'::text,
  at        timestamp with time zone DEFAULT now()
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SET search_path TO ''
  AS $function$
declare
  v_rule "better_supabase"."automations";
  v_fields jsonb;
  v_item jsonb;
  v_due timestamptz;
  v_since timestamptz;
  v_result jsonb;
  v_key text;
  v_inserted integer;
  v_fired jsonb := '[]'::jsonb;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')) then
    raise exception 'Only the service role runs timed rules' using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  select * into v_rule from "better_supabase"."automations" x where x."id" = run_timed_rule.rule;
  if v_rule."id" is null then
    raise exception 'No rule has this id' using errcode = 'P0002', hint = 'AUTOMATION_NOT_FOUND';
  end if;
  if not v_rule."enabled" or v_rule."timing" is null then
    return v_fired;
  end if;
  if jsonb_typeof(run_timed_rule.items) is distinct from 'array' then
    raise exception 'items must be an array of { id, subject }' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  v_fields := "better_supabase"."rule_field_map"(v_rule."subject_type");
  v_since := greatest(
    coalesce(v_rule."activated_at", '-infinity'::timestamptz),
    run_timed_rule.at - make_interval(mins => coalesce((v_rule."timing" ->> 'catchUpMinutes')::integer, 1440))
  );
  for v_item in select x.value from jsonb_array_elements(run_timed_rule.items) x loop
    v_due := "better_supabase"."rule_due"(v_rule."timing", v_item -> 'subject', v_fields, coalesce(run_timed_rule.time_zone, 'UTC'));
    if v_due is null or v_due > run_timed_rule.at or v_due <= v_since then
      continue;
    end if;
    v_result := "better_supabase"."rule_evaluate"(v_rule."conditions", v_item -> 'subject', v_fields, coalesce(run_timed_rule.time_zone, 'UTC'), run_timed_rule.at);
    if not (v_result ->> 'matched')::boolean then
      continue;
    end if;
    v_key := to_char(v_due at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"');
    insert into "better_supabase"."automation_occurrences" ("tenant_id", "rule_id", "subject_id", "occurrence")
    values (v_rule."tenant_id", v_rule."id", v_item ->> 'id', v_key)
    on conflict do nothing;
    get diagnostics v_inserted = row_count;
    if v_inserted = 0 then
      continue;
    end if;
    perform "better_supabase"."record_rule_evaluation"(v_rule."id", v_item ->> 'id', true, v_result -> 'results', 'live');
    v_fired := v_fired || jsonb_build_array(jsonb_build_object('subjectId', v_item ->> 'id', 'occurrence', v_key, 'due', v_due, 'results', v_result -> 'results'));
  end loop;
  return v_fired;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.set_rule_enabled (
  id      uuid,
  enabled boolean
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_row "better_supabase"."automations";
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select * into v_row from "better_supabase"."automations" x where x."id" = set_rule_enabled.id for update;
  if v_row."id" is null or not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.read'), false)) then
    raise exception 'No rule you can read has this id' using errcode = 'P0002', hint = 'AUTOMATION_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_row."tenant_id", 'automations.publish'), false)) then
    raise exception 'Publishing rules needs the publish permission' using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  if v_row."enabled" = coalesce(set_rule_enabled.enabled, false) then
    return jsonb_build_object('id', v_row."id", 'organizationId', v_row."tenant_id", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'name', v_row."name", 'description', v_row."description", 'conditions', v_row."conditions", 'actions', v_row."actions", 'enabled', v_row."enabled", 'stopProcessing', v_row."stop_processing", 'rank', v_row."rank", 'version', v_row."version", 'createdBy', v_row."created_by", 'updatedBy', v_row."updated_by", 'createdAt', v_row."created_at", 'updatedAt', v_row."updated_at", 'defaultKey', v_row."default_key", 'fromConditions', v_row."from_conditions", 'timing', v_row."timing", 'activatedAt', v_row."activated_at");
  end if;
  update "better_supabase"."automations" x set "enabled" = coalesce(set_rule_enabled.enabled, false), "activated_at" = case when coalesce(set_rule_enabled.enabled, false) then now() else x."activated_at" end, "updated_by" = auth.uid(), "updated_at" = now()
  where x."id" = v_row."id" returning * into v_row;
  if v_row."enabled" then
    perform better_supabase.audit_event(
    event_type => 'automation.enabled',
    category => 'configuration',
    target_type => 'rule',
    record_id => v_row."id"::text,
    target_label => v_row."name",
    tenant => (v_row."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_row."tenant_id"::text, 'ruleId', v_row."id"::text, 'name', v_row."name", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'version', v_row."version"),
    actor_id => auth.uid()
  );
  else
    perform better_supabase.audit_event(
    event_type => 'automation.disabled',
    category => 'configuration',
    target_type => 'rule',
    record_id => v_row."id"::text,
    target_label => v_row."name",
    tenant => (v_row."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_row."tenant_id"::text, 'ruleId', v_row."id"::text, 'name', v_row."name", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'version', v_row."version"),
    actor_id => auth.uid()
  );
  end if;
  return jsonb_build_object('id', v_row."id", 'organizationId', v_row."tenant_id", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'name', v_row."name", 'description', v_row."description", 'conditions', v_row."conditions", 'actions', v_row."actions", 'enabled', v_row."enabled", 'stopProcessing', v_row."stop_processing", 'rank', v_row."rank", 'version', v_row."version", 'createdBy', v_row."created_by", 'updatedBy', v_row."updated_by", 'createdAt', v_row."created_at", 'updatedAt', v_row."updated_at", 'defaultKey', v_row."default_key", 'fromConditions', v_row."from_conditions", 'timing', v_row."timing", 'activatedAt', v_row."activated_at");
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.timed_rules (
  tenant uuid DEFAULT NULL::uuid
)
  RETURNS jsonb
  LANGUAGE plpgsql
  STABLE
  SET search_path TO ''
  AS $function$
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')) then
    raise exception 'Only the service role lists timed rules' using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  return (
    select coalesce(jsonb_agg(jsonb_build_object('id', x."id", 'organizationId', x."tenant_id", 'subjectType', x."subject_type", 'trigger', x."trigger", 'name', x."name", 'description', x."description", 'conditions', x."conditions", 'actions', x."actions", 'enabled', x."enabled", 'stopProcessing', x."stop_processing", 'rank', x."rank", 'version', x."version", 'createdBy', x."created_by", 'updatedBy', x."updated_by", 'createdAt', x."created_at", 'updatedAt', x."updated_at", 'defaultKey', x."default_key", 'fromConditions', x."from_conditions", 'timing', x."timing", 'activatedAt', x."activated_at") order by x."tenant_id", x."rank" collate "C"), '[]'::jsonb)
    from "better_supabase"."automations" x
    where x."enabled" and x."timing" is not null
      and (timed_rules.tenant is null or x."tenant_id" = timed_rules.tenant)
  );
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.transfer_ownership_for (
  organization uuid,
  new_owner    uuid,
  reason       text,
  former_role  text DEFAULT 'admin'::text
)
  RETURNS boolean
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_variable
declare
  v_previous uuid[];
  v_member uuid;
begin
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')) then
    raise exception 'Only the service role or platform staff transfer ownership for an owner' using errcode = '42501', hint = 'ORGANIZATION_FORBIDDEN';
  end if;
  if nullif(btrim(reason), '') is null then
    raise exception 'A reason is required' using errcode = '22023', hint = 'ORGANIZATION_REASON_REQUIRED';
  end if;
  if not (exists (select 1 from "better_supabase"."organizations" o where o."id" = organization and o."deleted_at" is null and o."disabled_at" is null) and not better_supabase.tenant_disabled(organization)) then
    raise exception 'The organization is unavailable' using errcode = '42501', hint = 'ORGANIZATION_DISABLED';
  end if;
  if former_role = 'owner' or coalesce(former_role = 'owner', false) then
    raise exception 'The former owners can''t keep the owner role %', former_role using errcode = '22023', hint = 'ORGANIZATION_FORMER_ROLE_OWNER';
  end if;
  perform 1 from "public"."organization_memberships" m where m."organization_id" = organization order by m."user_id" for update;
  if not exists (select 1 from "public"."organization_memberships" m where m."organization_id" = organization and m."user_id" = new_owner) then
    raise exception 'The new owner must be a member' using errcode = 'P0002', hint = 'ORGANIZATION_NOT_MEMBER';
  end if;
  if better_supabase.user_disabled(new_owner) then
    raise exception 'The new owner is disabled' using errcode = '42501', hint = 'ORGANIZATION_FORBIDDEN';
  end if;
  select coalesce(array_agg(m."user_id"), '{}') into v_previous from "public"."organization_memberships" m
  where m."organization_id" = organization and m."user_id" <> new_owner and m."role" = 'owner';
  update "public"."organization_memberships" m set "role" = case
      when m."user_id" = new_owner then 'owner'
      else former_role
    end
  where m."organization_id" = organization
    and (m."user_id" = new_owner or m."user_id" = any (v_previous));
  declare
    v_hook regprocedure := to_regprocedure('"public"."after_member_change"(uuid, uuid, text)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid, $2::uuid, $3::text)', v_hook::oid::regproc)
        using organization, new_owner, 'owner';
    end if;
  end;
  foreach v_member in array v_previous loop
    declare
    v_hook regprocedure := to_regprocedure('"public"."after_member_change"(uuid, uuid, text)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid, $2::uuid, $3::text)', v_hook::oid::regproc)
        using organization, v_member, 'role';
    end if;
  end;
  end loop;
  perform better_supabase.audit_event(
    event_type => 'organization.ownership_transferred',
    category => 'membership',
    target_type => 'user',
    record_id => new_owner::text,
    tenant => (organization)::uuid,
    metadata => jsonb_build_object('organizationId', organization::text, 'userId', new_owner, 'role', 'owner', 'previousOwnerIds', to_jsonb(v_previous), 'reason', reason)
  );
  return true;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.update_invitation (
  invitation_id uuid,
  invitee_email text  DEFAULT NULL::text,
  invitee_role  text  DEFAULT NULL::text,
  prefill       jsonb DEFAULT NULL::jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_variable
declare
  service boolean := coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin');
  current_invite "better_supabase"."invitations";
  updated "better_supabase"."invitations";
  tenant uuid;
  platform_current "better_supabase"."platform_invitations";
  platform_updated "better_supabase"."platform_invitations";
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  if invitee_email is not null and btrim(invitee_email) = '' then
    raise exception 'The email address is empty' using errcode = 'P0002', hint = 'INVITATION_INVALID';
  end if;
  select * into current_invite from "better_supabase"."invitations" i
  where i."id" = invitation_id and i."accepted_at" is null and i."declined_at" is null and i."revoked_at" is null
  for update;
  if current_invite."id" is null then
    select * into platform_current from "better_supabase"."platform_invitations" i
    where i."id" = invitation_id and i."accepted_at" is null and i."declined_at" is null and i."revoked_at" is null
    for update;
    if platform_current."id" is not null then
      -- A caller who can't read the platform invitation, as its select
      -- policy decides, gets the answer an id that doesn't exist gets.
      if not service and not (select "better_supabase"."platform_invitations_readable"()) then
        raise exception 'No open invitation %', invitation_id using errcode = 'P0002', hint = 'INVITATION_INVALID';
      end if;
      if platform_current."expires_at" < now() then
        raise exception 'The invitation has expired; resend it to renew it' using errcode = 'P0002', hint = 'INVITATION_EXPIRED';
      end if;
      if not service and not (select coalesce(better_supabase.is_platform('platform.invite'), false)) then
        raise exception 'Not allowed to invite platform users' using errcode = '42501', hint = 'INVITATION_FORBIDDEN';
      end if;
      if invitee_role is not null and invitee_role is null then
        raise exception 'Unknown platform role %', invitee_role using errcode = '23514', hint = 'INVITATION_ROLE_UNKNOWN';
      end if;
      -- No platform role ceiling: holding the invite permission is enough.
      if invitee_email is not null then
        delete from "better_supabase"."platform_invitations" i
        where lower(i."email") = lower(btrim(invitee_email))
          and i."id" <> invitation_id and i."accepted_at" is null and i."declined_at" is null and i."revoked_at" is null;
      end if;
      platform_updated := platform_current;
    if invitee_email is not null then
      platform_updated."email" := lower(btrim(invitee_email));
    end if;
    if invitee_role is not null then
      platform_updated."role" := invitee_role;
    end if;
    update "better_supabase"."platform_invitations" i
    set "email" = platform_updated."email",
      "role" = platform_updated."role"
    where i."id" = invitation_id
    returning * into platform_updated;
      perform better_supabase.audit_event(
    event_type => 'invitation.updated',
    category => 'membership',
    target_type => 'invitation',
    record_id => platform_updated."id"::text,
    metadata => jsonb_build_object('invitationId', platform_updated."id", 'organizationId', null, 'email', platform_updated."email", 'role', platform_updated."role")
  );
      return (jsonb_build_object(
    'id', platform_updated."id",
    'tenant', null,
    'email', platform_updated."email",
    'role', platform_updated."role",
    'expires_at', platform_updated."expires_at",
    'created_at', platform_updated."created_at",
    'invited_by', platform_updated."invited_by",
    'organization', null,
    'prefill', '{}'::jsonb,
    'token', null
  ) || "better_supabase"."invitation_extra"(platform_updated."id")) - 'token';
    end if;
    raise exception 'No open invitation %', invitation_id using errcode = 'P0002', hint = 'INVITATION_INVALID';
  end if;
  -- A caller who can't read the invitation, as its select policy decides,
  -- gets the answer an id that doesn't exist gets.
  if not service and not (current_invite."tenant_id" in (select "better_supabase"."invitation_tenant_ids"())) then
    raise exception 'No open invitation %', invitation_id using errcode = 'P0002', hint = 'INVITATION_INVALID';
  end if;
  if current_invite."expires_at" < now() then
    raise exception 'The invitation has expired; resend it to renew it' using errcode = 'P0002', hint = 'INVITATION_EXPIRED';
  end if;
  tenant := current_invite."tenant_id";
  if not service and not coalesce(better_supabase.member_can(auth.uid(), tenant, 'members.invite'), false) then
    raise exception 'Not allowed to invite members' using errcode = '42501', hint = 'INVITATION_FORBIDDEN';
  end if;
  if better_supabase.tenant_disabled(tenant) or not exists (select 1 from "better_supabase"."organizations" o where o."id" = tenant) then
    raise exception 'The organization is not active' using errcode = 'P0002', hint = 'INVITATION_INVALID';
  end if;
  if invitee_role is not null and false then
    raise exception 'Unknown role %', invitee_role using errcode = '23514', hint = 'INVITATION_ROLE_UNKNOWN';
  end if;
  if not service and (
    not better_supabase.can_assign(tenant, current_invite."role"::text)
    or (invitee_role is not null and not better_supabase.can_assign(tenant, (invitee_role)::text))
  ) then
    raise exception 'That role is above your own' using errcode = '42501', hint = 'INVITATION_ROLE_FORBIDDEN';
  end if;
  if invitee_email is not null and exists (
    select 1 from "public"."organization_memberships" m join auth.users u on u.id = m."user_id"
    where m."organization_id" = tenant and lower(u.email) = lower(btrim(invitee_email))
  ) then
    raise exception '% is already a member', invitee_email using errcode = '23505', hint = 'INVITATION_ALREADY_MEMBER';
  end if;
  if invitee_email is not null then
    delete from "better_supabase"."invitations" i
    where i."tenant_id" = tenant
      and lower(i."email") = lower(btrim(invitee_email))
      and i."id" <> invitation_id
      and i."accepted_at" is null and i."declined_at" is null and i."revoked_at" is null;
  end if;

  updated := current_invite;
    if invitee_email is not null then
      updated."email" := lower(btrim(invitee_email));
    end if;
    if invitee_role is not null then
      updated."role" := invitee_role;
    end if;
    update "better_supabase"."invitations" i
    set "email" = updated."email",
      "role" = updated."role"
    where i."id" = invitation_id
    returning * into updated;
  perform better_supabase.audit_event(
    event_type => 'invitation.updated',
    category => 'membership',
    target_type => 'invitation',
    record_id => updated."id"::text,
    tenant => (tenant)::uuid,
    metadata => jsonb_build_object('invitationId', updated."id", 'organizationId', tenant::text, 'email', updated."email", 'role', updated."role")
  );
  return (jsonb_build_object(
    'id', updated."id",
    'tenant', updated."tenant_id",
    'email', updated."email",
    'role', updated."role",
    'expires_at', updated."expires_at",
    'created_at', updated."created_at",
    'invited_by', updated."invited_by",
    'organization', (select jsonb_build_object('id', o."id", 'name', o."name")
      from "better_supabase"."organizations" o where o."id" = updated."tenant_id"),
    'prefill', '{}'::jsonb,
    'token', null
  ) || "better_supabase"."invitation_extra"(updated."id")) - 'token';
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.update_organization (
  organization uuid,
  attrs        jsonb
)
  RETURNS boolean
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_variable
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin')) and not coalesce(better_supabase.member_can(auth.uid(), organization, 'organization.update'), false) then
    raise exception 'Not allowed to update the organization' using errcode = '42501', hint = 'ORGANIZATION_FORBIDDEN';
  end if;
  if jsonb_typeof(update_organization.attrs) = 'object' and exists (
    select 1 from jsonb_object_keys(update_organization.attrs) k where k <> all (array['name', 'slug']::text[])
  ) then
    raise exception 'Unknown organization attributes: %', (
      select string_agg(k, ', ' order by k) from jsonb_object_keys(update_organization.attrs) k where k <> all (array['name', 'slug']::text[])
    ) using errcode = '22023', hint = 'ORGANIZATION_ATTRIBUTE_UNKNOWN';
  end if;
  if attrs ? 'slug' then
    case "better_supabase"."organization_slug_problem"(coalesce(attrs ->> 'slug', ''), organization)
      when 'invalid' then raise exception 'Invalid slug "%"', attrs ->> 'slug' using errcode = '23514', hint = 'ORGANIZATION_SLUG_INVALID';
      when 'reserved' then raise exception 'The slug "%" is reserved', attrs ->> 'slug' using errcode = '23514', hint = 'ORGANIZATION_SLUG_RESERVED';
      when 'taken' then raise exception 'The slug "%" is taken', attrs ->> 'slug' using errcode = '23505', hint = 'ORGANIZATION_SLUG_TAKEN';
      else null;
    end case;
  end if;
  declare
    v_hook regprocedure := to_regprocedure('"public"."before_organization_update"(uuid, jsonb)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid, $2::jsonb)', v_hook::oid::regproc)
        using organization, attrs;
    end if;
  end;
  update "better_supabase"."organizations" o
  set "name" = case when attrs ? 'name' then r."name" else o."name" end,
    "slug" = case when attrs ? 'slug' then r."slug" else o."slug" end
  from jsonb_populate_record(null::"better_supabase"."organizations", attrs) r
  where o."id" = organization;
  if not found then
    raise exception 'No organization %', organization using errcode = 'P0002', hint = 'ORGANIZATION_NOT_FOUND';
  end if;
  declare
    v_hook regprocedure := to_regprocedure('"public"."after_organization_update"(uuid, jsonb)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid, $2::jsonb)', v_hook::oid::regproc)
        using organization, attrs;
    end if;
  end;
  perform better_supabase.audit_event(
    event_type => 'organization.updated',
    category => 'configuration',
    target_type => 'organization',
    record_id => organization::text,
    tenant => (organization)::uuid,
    metadata => jsonb_build_object('organizationId', organization::text, 'userId', auth.uid())
  );
  return true;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.update_team (
  team        uuid,
  name        text,
  description text
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  v_tenant uuid;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  select "tenant_id" into v_tenant from "better_supabase"."teams" where "id" = update_team.team;
  if not found then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.read'), false)) then
    raise exception 'team not found' using errcode = 'P0002', hint = 'TEAM_NOT_FOUND';
  end if;
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or coalesce(better_supabase.can('tenant', v_tenant, 'teams.manage'), false)) then
    raise exception 'not allowed to manage teams' using errcode = '42501', hint = 'TEAM_FORBIDDEN';
  end if;
  update "better_supabase"."teams" as t
  set "name" = coalesce(update_team.name, t."name"),
      "description" = coalesce(update_team.description, t."description"),
      "updated_at" = now()
  where t."id" = update_team.team;
  perform better_supabase.audit_event(
    event_type => 'team.updated',
    category => 'membership',
    target_type => 'team',
    record_id => (update_team.team)::text,
    tenant => (v_tenant)::uuid,
    metadata => jsonb_build_object('organizationId', v_tenant, 'id', update_team.team, 'name', update_team.name)
  );
  return (select jsonb_build_object('id', x."id", 'name', x."name", 'slug', x."slug", 'description', x."description", 'status', x."status") from "better_supabase"."teams" x where x."id" = update_team.team);
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.upsert_rule (
  tenant uuid,
  rule   jsonb
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
#variable_conflict use_variable
declare
  v_id uuid;
  v_old "better_supabase"."automations";
  v_row "better_supabase"."automations";
  v_subject_type text;
  v_trigger text;
  v_name text;
  v_description text;
  v_conditions jsonb;
  v_actions jsonb;
  v_enabled boolean;
  v_stop boolean;
  v_fields jsonb;
  v_action jsonb;
  v_from jsonb;
  v_timing jsonb;
  v_activated timestamptz;
begin
  if not (permdock.permdock_actor_may_write()) then
    raise exception 'This session is read-only' using errcode = '42501', hint = 'ACTOR_READ_ONLY';
  end if;
  if jsonb_typeof(rule) is distinct from 'object' then
    raise exception 'rule must be an object' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  v_id := nullif(rule ->> 'id', '')::uuid;
  if v_id is not null then
    select * into v_old from "better_supabase"."automations" x where x."id" = v_id and x."tenant_id" = upsert_rule.tenant for update;
    if v_old."id" is null then
      raise exception 'No rule in this organization has this id' using errcode = 'P0002', hint = 'AUTOMATION_NOT_FOUND';
    end if;
    if rule ? 'version' and (rule ->> 'version')::integer is distinct from v_old."version" then
      raise exception 'The rule changed since it was read' using errcode = '40001', hint = 'AUTOMATION_CONFLICT';
    end if;
    if rule ? 'subjectType' and rule ->> 'subjectType' is distinct from v_old."subject_type" then
      raise exception 'A rule''s subject type can''t change' using errcode = '22023', hint = 'AUTOMATION_INVALID';
    end if;
  end if;
  v_subject_type := coalesce(v_old."subject_type", rule ->> 'subjectType');
  v_from := case when rule ? 'fromConditions' then nullif(rule -> 'fromConditions', 'null'::jsonb) else v_old."from_conditions" end;
  v_timing := case when rule ? 'timing' then nullif(rule -> 'timing', 'null'::jsonb) else v_old."timing" end;
  v_trigger := coalesce(rule ->> 'trigger', v_old."trigger", case when v_timing is not null then v_subject_type || '.due' end);
  v_name := coalesce(nullif(trim(rule ->> 'name'), ''), v_old."name");
  v_description := case when rule ? 'description' then nullif(trim(rule ->> 'description'), '') else v_old."description" end;
  v_conditions := coalesce(rule -> 'conditions', v_old."conditions", '{"id": "root", "type": "group", "combinator": "and", "rules": []}'::jsonb);
  v_actions := coalesce(rule -> 'actions', v_old."actions", '[]'::jsonb);
  v_enabled := coalesce((rule ->> 'enabled')::boolean, v_old."enabled", false);
  v_stop := coalesce((rule ->> 'stopProcessing')::boolean, v_old."stop_processing", false);
  if not (coalesce(nullif((select auth.jwt()) ->> 'role', ''), session_user::text) in ('service_role', 'postgres', 'supabase_admin') or (case when (v_enabled or coalesce(v_old."enabled", false)) then coalesce(better_supabase.can('tenant', upsert_rule.tenant, 'automations.publish'), false) else coalesce(better_supabase.can('tenant', upsert_rule.tenant, 'automations.write'), false) end)) then
    raise exception 'You need % to save this rule', case when (v_enabled or coalesce(v_old."enabled", false)) then '''automations.publish''' else '''automations.write''' end using errcode = '42501', hint = 'AUTOMATION_FORBIDDEN';
  end if;
  if v_subject_type is null or v_subject_type !~ '^[a-z][a-z0-9_-]{0,62}$' then
    raise exception 'A rule needs a subject type' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  if v_trigger is null or length(v_trigger) > 128 or v_trigger !~ '^[a-z][a-z0-9_]*([.:][a-z0-9_]+)*$' then
    raise exception 'A rule needs a trigger such as expense.submitted' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  if v_name is null or length(v_name) > 200 then
    raise exception 'A rule needs a name of at most 200 characters' using errcode = '22023', hint = 'AUTOMATION_INVALID';
  end if;
  v_fields := "better_supabase"."rule_field_map"(v_subject_type);
  if v_fields = '{}'::jsonb and v_old."default_key" is null then
    raise exception 'No rule fields for %; sync them first', v_subject_type using errcode = '22023', hint = 'RULE_SUBJECT_UNKNOWN';
  end if;
  perform "better_supabase"."rule_check"(v_conditions, v_fields, 1);
  if v_from is not null then
    if jsonb_typeof(v_from) is distinct from 'object' or v_from ->> 'type' is distinct from 'group' then
      raise exception 'fromConditions must be a group' using errcode = '22023', hint = 'AUTOMATION_INVALID';
    end if;
    perform "better_supabase"."rule_check"(v_from, v_fields, 1);
  end if;
  if v_timing is not null then
    if v_from is not null then
      raise exception 'A timed rule can''t also have fromConditions' using errcode = '22023', hint = 'AUTOMATION_INVALID';
    end if;
    if jsonb_typeof(v_timing) is distinct from 'object'
      or jsonb_typeof(v_timing -> 'field') is distinct from 'string'
      or jsonb_typeof(v_timing -> 'offset') is distinct from 'number'
      or (v_timing ->> 'offset') !~ '^-?[0-9]{1,6}$'
      or v_timing ->> 'unit' is null or v_timing ->> 'unit' not in ('minute', 'hour', 'day', 'week', 'month')
      or (v_timing ? 'catchUpMinutes' and (jsonb_typeof(v_timing -> 'catchUpMinutes') is distinct from 'number'
        or (v_timing ->> 'catchUpMinutes') !~ '^[0-9]{1,6}$' or (v_timing ->> 'catchUpMinutes')::integer < 1)) then
      raise exception 'timing is { field, offset, unit: minute | hour | day | week | month, catchUpMinutes? }' using errcode = '22023', hint = 'AUTOMATION_INVALID';
    end if;
    if v_fields -> (v_timing ->> 'field') is null then
      raise exception 'No rule field %', v_timing ->> 'field' using errcode = '22023', hint = 'RULE_FIELD_UNKNOWN';
    end if;
    if v_fields -> (v_timing ->> 'field') ->> 'type' <> 'date' then
      raise exception 'timing.field must be a date field' using errcode = '22023', hint = 'AUTOMATION_INVALID';
    end if;
  end if;
  v_activated := case
    when v_enabled and (not coalesce(v_old."enabled", false) or v_old."timing" is distinct from v_timing) then now()
    else v_old."activated_at"
  end;
  if jsonb_typeof(v_actions) is distinct from 'array' or jsonb_array_length(v_actions) > 20 then
    raise exception 'actions must be an array of at most 20 entries' using errcode = '22023', hint = 'AUTOMATION_ACTIONS_INVALID';
  end if;
  for v_action in select x.value from jsonb_array_elements(v_actions) x loop
    if jsonb_typeof(v_action) is distinct from 'object' or v_action ->> 'kind' is null
      or length(v_action ->> 'kind') > 128 or v_action ->> 'kind' !~ '^[a-z][a-z0-9_]*([.][a-z0-9_]+)*$'
      or (v_action ? 'config' and jsonb_typeof(v_action -> 'config') is distinct from 'object') then
      raise exception 'Every action needs a kind such as approvals.request and an optional config object' using errcode = '22023', hint = 'AUTOMATION_ACTIONS_INVALID';
    end if;
  end loop;
  declare
    v_hook regprocedure := to_regprocedure('"public"."before_automation_save"(uuid, jsonb)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid, $2::jsonb)', v_hook::oid::regproc)
        using upsert_rule.tenant, upsert_rule.rule;
    end if;
  end;
  if v_old."id" is null then
    insert into "better_supabase"."automations" ("tenant_id", "subject_type", "trigger", "name", "description", "conditions", "actions", "enabled", "stop_processing", "from_conditions", "timing", "activated_at", "rank")
    values (upsert_rule.tenant, v_subject_type, v_trigger, v_name, v_description, v_conditions, v_actions, v_enabled, v_stop, v_from, v_timing, v_activated,
      case
    when (select max(x."rank" collate "C") from "better_supabase"."automations" x where x."tenant_id" = upsert_rule.tenant and x."subject_type" = v_subject_type) is null then 'V'
    when length(substring((select max(x."rank" collate "C") from "better_supabase"."automations" x where x."tenant_id" = upsert_rule.tenant and x."subject_type" = v_subject_type) from '^z*')) = length((select max(x."rank" collate "C") from "better_supabase"."automations" x where x."tenant_id" = upsert_rule.tenant and x."subject_type" = v_subject_type)) then (select max(x."rank" collate "C") from "better_supabase"."automations" x where x."tenant_id" = upsert_rule.tenant and x."subject_type" = v_subject_type) || 'V'
    else left((select max(x."rank" collate "C") from "better_supabase"."automations" x where x."tenant_id" = upsert_rule.tenant and x."subject_type" = v_subject_type), length(substring((select max(x."rank" collate "C") from "better_supabase"."automations" x where x."tenant_id" = upsert_rule.tenant and x."subject_type" = v_subject_type) from '^z*'))) || substr('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz', (strpos('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz', substr((select max(x."rank" collate "C") from "better_supabase"."automations" x where x."tenant_id" = upsert_rule.tenant and x."subject_type" = v_subject_type), length(substring((select max(x."rank" collate "C") from "better_supabase"."automations" x where x."tenant_id" = upsert_rule.tenant and x."subject_type" = v_subject_type) from '^z*')) + 1, 1)) - 1 + 62) / 2 + 1, 1)
  end)
    returning * into v_row;
  elsif v_old."trigger" = v_trigger and v_old."name" = v_name
    and v_old."description" is not distinct from v_description
    and v_old."conditions" = v_conditions and v_old."actions" = v_actions
    and v_old."from_conditions" is not distinct from v_from
    and v_old."timing" is not distinct from v_timing
    and v_old."enabled" = v_enabled and v_old."stop_processing" = v_stop then
    return jsonb_build_object('id', v_old."id", 'organizationId', v_old."tenant_id", 'subjectType', v_old."subject_type", 'trigger', v_old."trigger", 'name', v_old."name", 'description', v_old."description", 'conditions', v_old."conditions", 'actions', v_old."actions", 'enabled', v_old."enabled", 'stopProcessing', v_old."stop_processing", 'rank', v_old."rank", 'version', v_old."version", 'createdBy', v_old."created_by", 'updatedBy', v_old."updated_by", 'createdAt', v_old."created_at", 'updatedAt', v_old."updated_at", 'defaultKey', v_old."default_key", 'fromConditions', v_old."from_conditions", 'timing', v_old."timing", 'activatedAt', v_old."activated_at");
  else
    update "better_supabase"."automations" x set
      "trigger" = v_trigger,
      "name" = v_name,
      "description" = v_description,
      "conditions" = v_conditions,
      "actions" = v_actions,
      "enabled" = v_enabled,
      "stop_processing" = v_stop,
      "from_conditions" = v_from,
      "timing" = v_timing,
      "activated_at" = v_activated,
      "version" = x."version" + 1,
      "updated_by" = auth.uid(),
      "updated_at" = now()
    where x."id" = v_old."id"
    returning * into v_row;
  end if;
  insert into "better_supabase"."automation_versions" ("rule_id", "version", "tenant_id", "name", "conditions", "actions", "saved_by")
  values (v_row."id", v_row."version", v_row."tenant_id", v_row."name", v_row."conditions", v_row."actions", auth.uid())
  on conflict do nothing;
  if v_old."id" is null then
    perform better_supabase.audit_event(
    event_type => 'automation.created',
    category => 'configuration',
    target_type => 'rule',
    record_id => v_row."id"::text,
    target_label => v_row."name",
    tenant => (v_row."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_row."tenant_id"::text, 'ruleId', v_row."id"::text, 'name', v_row."name", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'version', v_row."version"),
    actor_id => auth.uid()
  );
  else
    perform better_supabase.audit_event(
    event_type => 'automation.updated',
    category => 'configuration',
    target_type => 'rule',
    record_id => v_row."id"::text,
    target_label => v_row."name",
    tenant => (v_row."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_row."tenant_id"::text, 'ruleId', v_row."id"::text, 'name', v_row."name", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'version', v_row."version"),
    actor_id => auth.uid()
  );
  end if;
  if v_row."enabled" and not coalesce(v_old."enabled", false) then
    perform better_supabase.audit_event(
    event_type => 'automation.enabled',
    category => 'configuration',
    target_type => 'rule',
    record_id => v_row."id"::text,
    target_label => v_row."name",
    tenant => (v_row."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_row."tenant_id"::text, 'ruleId', v_row."id"::text, 'name', v_row."name", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'version', v_row."version"),
    actor_id => auth.uid()
  );
  elsif not v_row."enabled" and coalesce(v_old."enabled", false) then
    perform better_supabase.audit_event(
    event_type => 'automation.disabled',
    category => 'configuration',
    target_type => 'rule',
    record_id => v_row."id"::text,
    target_label => v_row."name",
    tenant => (v_row."tenant_id")::uuid,
    metadata => jsonb_build_object('organizationId', v_row."tenant_id"::text, 'ruleId', v_row."id"::text, 'name', v_row."name", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'version', v_row."version"),
    actor_id => auth.uid()
  );
  end if;
  declare
    v_hook regprocedure := to_regprocedure('"public"."after_automation_save"(uuid)');
  begin
    if v_hook is not null then
      execute format('select %s($1::uuid)', v_hook::oid::regproc)
        using v_row."id";
    end if;
  end;
  return jsonb_build_object('id', v_row."id", 'organizationId', v_row."tenant_id", 'subjectType', v_row."subject_type", 'trigger', v_row."trigger", 'name', v_row."name", 'description', v_row."description", 'conditions', v_row."conditions", 'actions', v_row."actions", 'enabled', v_row."enabled", 'stopProcessing', v_row."stop_processing", 'rank', v_row."rank", 'version', v_row."version", 'createdBy', v_row."created_by", 'updatedBy', v_row."updated_by", 'createdAt', v_row."created_at", 'updatedAt', v_row."updated_at", 'defaultKey', v_row."default_key", 'fromConditions', v_row."from_conditions", 'timing', v_row."timing", 'activatedAt', v_row."activated_at");
end;
$function$;

ALTER TABLE "better_supabase"."approval_links"
  ADD CONSTRAINT "approval_links_request_id_fkey" FOREIGN KEY (request_id) REFERENCES better_supabase.approval_requests(id) ON DELETE CASCADE;

ALTER TABLE "better_supabase"."automation_occurrences"
  ADD CONSTRAINT "automation_occurrences_rule_id_fkey" FOREIGN KEY (rule_id) REFERENCES better_supabase.automations(id) ON DELETE CASCADE;

CREATE INDEX approval_links_request_idx ON better_supabase.approval_links USING btree (request_id, approver);

CREATE INDEX automation_occurrences_tenant_idx ON better_supabase.automation_occurrences USING btree (tenant_id, fired_at DESC);

REVOKE ALL ON FUNCTION "better_supabase"."confirm_approval_link"(text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."confirm_approval_link"(text, text) TO "authenticated", "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."issue_approval_link"(uuid, uuid, text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."issue_approval_link"(uuid, uuid, text, text) TO "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."matching_rules"(uuid, text, text, jsonb, text, jsonb) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."matching_rules"(uuid, text, text, jsonb, text, jsonb) TO "authenticated", "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."open_approval_link"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."open_approval_link"(text) TO "authenticated", "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."preview_rule"(uuid, jsonb, jsonb, text, timestamp WITH time zone) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."preview_rule"(uuid, jsonb, jsonb, text, timestamp WITH time zone) TO "authenticated", "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."rule_due"(jsonb, jsonb, jsonb, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."rule_due"(jsonb, jsonb, jsonb, text) TO "anon", "authenticated", "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."rule_from_evaluate"(jsonb, jsonb, jsonb, text, timestamp WITH time zone) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."rule_from_evaluate"(jsonb, jsonb, jsonb, text, timestamp WITH time zone) TO "anon", "authenticated", "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."rule_token"(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."rule_token"(text) TO "anon", "authenticated", "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."run_rules"(uuid, text, text, text, jsonb, text, jsonb) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."run_rules"(uuid, text, text, text, jsonb, text, jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."run_timed_rule"(uuid, jsonb, text, timestamp WITH time zone) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."run_timed_rule"(uuid, jsonb, text, timestamp WITH time zone) TO "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."timed_rules"(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."timed_rules"(uuid) TO "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."transfer_ownership_for"(uuid, uuid, text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."transfer_ownership_for"(uuid, uuid, text, text) TO "service_role";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "better_supabase"."approval_links" TO "service_role";

GRANT DELETE, INSERT, MAINTAIN, REFERENCES, SELECT, TRIGGER, TRUNCATE, UPDATE ON TABLE "better_supabase"."automation_occurrences" TO "service_role";
