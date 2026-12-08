SET local check_function_bodies = off;

DROP POLICY "bsb_access_requests_read" ON "better_supabase"."access_requests";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."access_requests";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."access_requests";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."access_requests";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."access_requests";

DROP POLICY "bsb_approval_decisions_read" ON "better_supabase"."approval_decisions";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."approval_decisions";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."approval_decisions";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."approval_decisions";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."approval_decisions";

DROP POLICY "bsb_approval_items_read" ON "better_supabase"."approval_items";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."approval_items";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."approval_items";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."approval_items";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."approval_items";

DROP POLICY "bsb_approval_requests_read" ON "better_supabase"."approval_requests";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."approval_requests";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."approval_requests";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."approval_requests";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."approval_requests";

DROP POLICY "bsb_invitations_read" ON "better_supabase"."invitations";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."invitations";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."invitations";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."invitations";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."invitations";

DROP POLICY "bsb_organization_payment_accounts_read" ON "better_supabase"."organization_payment_accounts";

DROP POLICY "bsb_organization_profiles_read" ON "better_supabase"."organization_profiles";

DROP POLICY "bsb_organization_settings_delete" ON "better_supabase"."organization_settings";

DROP POLICY "bsb_organization_settings_insert" ON "better_supabase"."organization_settings";

DROP POLICY "bsb_organization_settings_read" ON "better_supabase"."organization_settings";

DROP POLICY "bsb_organization_settings_update" ON "better_supabase"."organization_settings";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."organization_settings";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."organization_settings";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."organization_settings";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."organization_settings";

DROP POLICY "bsb_organizations_read" ON "better_supabase"."organizations";

DROP POLICY "bsb_relations_read" ON "better_supabase"."relations";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."relations";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."relations";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."relations";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."relations";

DROP POLICY "bsb_service_principals_read" ON "better_supabase"."service_principals";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."service_principals";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."service_principals";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."service_principals";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."service_principals";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."share_links";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."share_links";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."share_links";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."share_links";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."support_requests";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."support_requests";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."support_requests";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."support_requests";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."support_sessions";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."support_sessions";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."support_sessions";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."support_sessions";

DROP POLICY "bsb_team_members_read" ON "better_supabase"."team_members";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."team_members";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."team_members";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."team_members";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."team_members";

DROP POLICY "bsb_teams_read" ON "better_supabase"."teams";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."teams";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."teams";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."teams";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."teams";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."usage_counters";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."usage_counters";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."usage_counters";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."usage_counters";

DROP POLICY "bsb_usage_counters_read" ON "better_supabase"."usage_counters";

DROP POLICY "bsb_tenant_scope_delete" ON "better_supabase"."usage_quotas";

DROP POLICY "bsb_tenant_scope_insert" ON "better_supabase"."usage_quotas";

DROP POLICY "bsb_tenant_scope_select" ON "better_supabase"."usage_quotas";

DROP POLICY "bsb_tenant_scope_update" ON "better_supabase"."usage_quotas";

DROP POLICY "bsb_usage_quotas_read" ON "better_supabase"."usage_quotas";

DROP POLICY "bsb_tenant_scope_delete" ON "public"."organization_memberships";

DROP POLICY "bsb_tenant_scope_insert" ON "public"."organization_memberships";

DROP POLICY "bsb_tenant_scope_select" ON "public"."organization_memberships";

DROP POLICY "bsb_tenant_scope_update" ON "public"."organization_memberships";

DROP VIEW "better_supabase"."maintenance_jobs";

CREATE OR REPLACE FUNCTION better_supabase.list_share_links (
  subject_type text,
  subject_id   text
)
  RETURNS jsonb
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select coalesce(jsonb_agg(jsonb_build_object('id', l."id", 'role', l."role", 'expiresAt', l."expires_at", 'revokedAt', l."revoked_at", 'downloadAllowed', l."download_allowed", 'passwordRequired', l."password_hash" is not null)), '[]'::jsonb)
  from "better_supabase"."share_links" l
  where l."subject_type" = list_share_links.subject_type
    and l."subject_id" = list_share_links.subject_id
    and (
      auth.role() = 'service_role'
      or l."created_by" = (select auth.uid())
      or l."tenant_id" = any(array(select better_supabase.tenant_ids_with('quotes.read')))
    )
$function$;

CREATE OR REPLACE FUNCTION better_supabase.prune_auth_tables (
  refresh_tokens_older_than interval DEFAULT '1 day'::interval,
  sessions_older_than       interval DEFAULT '3 days'::interval,
  audit_log_older_than      interval DEFAULT NULL::interval,
  batch                     integer  DEFAULT 10000
)
  RETURNS jsonb
  LANGUAGE plpgsql
  SET search_path TO ''
  AS $function$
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
$function$;

CREATE OR REPLACE FUNCTION better_supabase.purge_cron_run_details (
  older_than interval DEFAULT '7 days'::interval,
  batch      integer  DEFAULT 10000
)
  RETURNS integer
  LANGUAGE plpgsql
  SET search_path TO ''
  AS $function$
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
$function$;

CREATE VIEW "better_supabase"."maintenance_jobs" WITH (security_invoker=true) AS  SELECT j.job,
    j.fn AS function,
    j.every_interval AS every,
    s.last_run_at,
    s.last_status,
    s.last_error,
    COALESCE(s.runs, (0)::bigint) AS runs,
    ((s.last_run_at IS NULL) OR ((s.last_run_at + j.every_interval) <= now())) AS due
   FROM (( VALUES ('expire_approvals'::text,'"better_supabase"."expire_approvals"'::text,'00:15:00'::interval), ('expire_support_sessions'::text,'"better_supabase"."expire_support_sessions"'::text,'00:05:00'::interval), ('prune_auth_tables'::text,'better_supabase.prune_auth_tables'::text,'01:00:00'::interval), ('purge_cron_run_details'::text,'better_supabase.purge_cron_run_details'::text,'01:00:00'::interval), ('purge_usage_events'::text,'"better_supabase"."purge_usage_events"'::text,'1 day'::interval)) j(job, fn, every_interval)
     LEFT JOIN better_supabase.maintenance_state s ON ((s.job = j.job)));

CREATE POLICY "bsb_access_requests_read" ON "better_supabase"."access_requests"
  FOR SELECT
  TO "authenticated"
  USING (((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('access_requests.read'::text) AS tenant_ids_with))) OR (user_id = ( SELECT auth.uid() AS uid))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."access_requests"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."access_requests"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."access_requests"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR ((tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('access_requests.read'::text) AS tenant_ids_with))) OR (user_id = ( SELECT auth.uid() AS uid)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."access_requests"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_approval_decisions_read" ON "better_supabase"."approval_decisions"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('approvals.read'::text) AS tenant_ids_with))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."approval_decisions"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."approval_decisions"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."approval_decisions"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('approvals.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."approval_decisions"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_approval_items_read" ON "better_supabase"."approval_items"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('approvals.read'::text) AS tenant_ids_with))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."approval_items"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."approval_items"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."approval_items"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('approvals.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."approval_items"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_approval_requests_read" ON "better_supabase"."approval_requests"
  FOR SELECT
  TO "authenticated"
  USING
    ((((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('approvals.read'::text) AS tenant_ids_with))) AND (NOT (subject_type = 'support_request'::text))) OR
    (requested_by = ( SELECT auth.uid() AS uid))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."approval_requests"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."approval_requests"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."approval_requests"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (((tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('approvals.read'::text) AS tenant_ids_with))) AND (NOT (subject_type = 'support_request'::text))) OR
    (requested_by = ( SELECT auth.uid() AS uid)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."approval_requests"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_invitations_read" ON "better_supabase"."invitations"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.invitation_tenant_ids() AS invitation_tenant_ids))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."invitations"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."invitations"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."invitations"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.invitation_tenant_ids() AS invitation_tenant_ids)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."invitations"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_organization_payment_accounts_read" ON "better_supabase"."organization_payment_accounts"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_organization_profiles_read" ON "better_supabase"."organization_profiles"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_organization_settings_delete" ON "better_supabase"."organization_settings"
  FOR DELETE
  TO "authenticated"
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('settings.update'::text) AS tenant_ids_with))) AND ( SELECT permdock.permdock_actor_may_write() AS
    permdock_actor_may_write)));

CREATE POLICY "bsb_organization_settings_insert" ON "better_supabase"."organization_settings"
  FOR INSERT
  TO "authenticated"
  WITH
    CHECK
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('settings.update'::text) AS tenant_ids_with))) AND ( SELECT permdock.permdock_actor_may_write() AS
    permdock_actor_may_write)));

CREATE POLICY "bsb_organization_settings_read" ON "better_supabase"."organization_settings"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('settings.read'::text) AS tenant_ids_with))));

CREATE POLICY "bsb_organization_settings_update" ON "better_supabase"."organization_settings"
  FOR UPDATE
  TO "authenticated"
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('settings.update'::text) AS tenant_ids_with))) AND ( SELECT permdock.permdock_actor_may_write() AS
    permdock_actor_may_write)))
  WITH
    CHECK
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('settings.update'::text) AS tenant_ids_with))) AND ( SELECT permdock.permdock_actor_may_write() AS
    permdock_actor_may_write)));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."organization_settings"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('settings.update'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."organization_settings"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH
    CHECK
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('settings.update'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."organization_settings"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('settings.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."organization_settings"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('settings.update'::text) AS tenant_ids_with)))))
  WITH
    CHECK
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('settings.update'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_organizations_read" ON "better_supabase"."organizations"
  FOR SELECT
  TO "authenticated"
  USING ((id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_relations_read" ON "better_supabase"."relations"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('relations.read'::text) AS tenant_ids_with))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."relations"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."relations"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."relations"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('relations.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."relations"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_service_principals_read" ON "better_supabase"."service_principals"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('service_accounts.read'::text) AS tenant_ids_with))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."service_principals"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."service_principals"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."service_principals"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('service_accounts.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."service_principals"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."share_links"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."share_links"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."share_links"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."share_links"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."support_requests"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."support_requests"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."support_requests"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR ((admin_id = ( SELECT auth.uid() AS uid)) OR ( SELECT
    better_supabase.is_platform('impersonation.read'::text) AS is_platform))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."support_requests"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."support_sessions"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."support_sessions"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."support_sessions"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR ( SELECT better_supabase.is_platform('impersonation.read'::text) AS
    is_platform)));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."support_sessions"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_team_members_read" ON "better_supabase"."team_members"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('teams.read'::text) AS tenant_ids_with))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."team_members"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."team_members"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."team_members"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('teams.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."team_members"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_teams_read" ON "better_supabase"."teams"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('teams.read'::text) AS tenant_ids_with))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."teams"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."teams"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."teams"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('teams.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."teams"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."usage_counters"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."usage_counters"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."usage_counters"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('usage.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."usage_counters"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_usage_counters_read" ON "better_supabase"."usage_counters"
  FOR SELECT
  TO "authenticated"
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('usage.read'::text) AS tenant_ids_with))));

CREATE POLICY "bsb_tenant_scope_delete" ON "better_supabase"."usage_quotas"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "better_supabase"."usage_quotas"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "better_supabase"."usage_quotas"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR ((tenant_id IS NULL) OR (tenant_id = ANY (ARRAY( SELECT
    better_supabase.tenant_ids_with('usage.read'::text) AS tenant_ids_with))))));

CREATE POLICY "bsb_tenant_scope_update" ON "better_supabase"."usage_quotas"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((tenant_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_usage_quotas_read" ON "better_supabase"."usage_quotas"
  FOR SELECT
  TO "authenticated"
  USING (((tenant_id IS NULL) OR (tenant_id = ANY (ARRAY( SELECT better_supabase.tenant_ids_with('usage.read'::text) AS tenant_ids_with)))));

CREATE POLICY "bsb_tenant_scope_delete" ON "public"."organization_memberships"
  AS RESTRICTIVE
  FOR DELETE
  TO PUBLIC
  USING ((organization_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_insert" ON "public"."organization_memberships"
  AS RESTRICTIVE
  FOR INSERT
  TO PUBLIC
  WITH CHECK ((organization_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

CREATE POLICY "bsb_tenant_scope_select" ON "public"."organization_memberships"
  AS RESTRICTIVE
  FOR SELECT
  TO PUBLIC
  USING
    (((organization_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))) OR ((user_id = ( SELECT auth.uid() AS uid)) OR (organization_id
    = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))));

CREATE POLICY "bsb_tenant_scope_update" ON "public"."organization_memberships"
  AS RESTRICTIVE
  FOR UPDATE
  TO PUBLIC
  USING ((organization_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))))
  WITH CHECK ((organization_id = ANY (ARRAY( SELECT better_supabase.member_organization_ids() AS member_organization_ids))));

REVOKE ALL ON FUNCTION "better_supabase"."prune_auth_tables"(interval, interval, interval, integer) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."prune_auth_tables"(interval, interval, interval, integer) TO "service_role";

REVOKE ALL ON FUNCTION "better_supabase"."purge_cron_run_details"(interval, integer) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION "better_supabase"."purge_cron_run_details"(interval, integer) TO "service_role";

GRANT SELECT ON TABLE "better_supabase"."maintenance_jobs" TO "service_role";
