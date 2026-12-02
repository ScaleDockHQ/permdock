SET local check_function_bodies = off;

CREATE OR REPLACE FUNCTION better_supabase.delete_usage_quota (
  tenant uuid,
  plan   text,
  meter  text
)
  RETURNS boolean
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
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
$function$;

CREATE OR REPLACE FUNCTION better_supabase.organization_profile_updated_at (
  subject_id text
)
  RETURNS timestamp WITH time zone
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
  select x."updated_at" from "better_supabase"."organization_profiles" x where x."tenant_id" = better_supabase.try_column_type(organization_profile_updated_at.subject_id, (null::"better_supabase"."organization_profiles")."tenant_id")
$function$;

CREATE OR REPLACE FUNCTION better_supabase.session_active()
  RETURNS boolean
  LANGUAGE plpgsql
  STABLE
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
declare
  claims jsonb := auth.jwt();
  session text := claims ->> 'session_id';
  memo_key text;
  memo text;
  active boolean;
begin
  if claims -> 'act' is not null or session is null then
    return true;
  end if;
  if session !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then
    return false;
  end if;
  memo_key := session || ':' || coalesce(claims ->> 'sub', '');
  memo := current_setting('bsb.session_active', true);
  if memo = memo_key || ':t' then
    return true;
  end if;
  if memo = memo_key || ':f' then
    return false;
  end if;
  active := exists (
    select 1
    from auth.sessions s
    join auth.users u on u.id = s.user_id
    where s.id = session::uuid
      and s.user_id = (claims ->> 'sub')::uuid
      and (s.not_after is null or s.not_after > now())
      and (u.banned_until is null or u.banned_until <= now())
      and u.deleted_at is null
  );
  perform set_config(
    'bsb.session_active',
    memo_key || case when active then ':t' else ':f' end,
    true
  );
  return active;
end;
$function$;

CREATE OR REPLACE FUNCTION better_supabase.set_usage_quota (
  tenant      uuid,
  plan        text,
  meter       text,
  quota_limit numeric,
  period      text    DEFAULT 'month'::text
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO ''
  AS $function$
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
$function$;

CREATE INDEX relations_source_lookup_idx ON better_supabase.relations USING btree (source_type, source_id, kind);

CREATE INDEX relations_target_lookup_idx ON better_supabase.relations USING btree (target_type, target_id, kind);

CREATE INDEX share_links_subject_lookup_idx ON better_supabase.share_links USING btree (subject_type, subject_id);

CREATE INDEX subject_user_state_user_idx ON better_supabase.subject_user_state USING btree (user_id, subject_type);
