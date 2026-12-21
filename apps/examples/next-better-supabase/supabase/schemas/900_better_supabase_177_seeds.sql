-- better-supabase module: seeds
-- @bsb-block seeds@1 managed
-- @bsb-hash sha256:a86af18b79187fb239f093325ea3ca2812b3e47fad629d033c7be04b989c8965
-- seed_tenant_defaults(tenant, variants, locale) applies the defaults every installed block declares, in install order, then backfills the metrics for the organization when the metrics block is installed. The organizations block calls it when an organization is created.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

-- Applies the defaults of every installed module to an organization. Call it
-- from the organization's create hook or with `better-supabase db seed --defaults`.
create or replace function "better_supabase".seed_tenant_defaults (
  p_tenant   uuid,
  p_variants jsonb default '{}'::jsonb,
  p_locale   text  default 'en'
)
  returns void
  language plpgsql
  security definer
  set search_path = ''
  as $$
begin
  null;
end;
$$;

revoke execute
  on function "better_supabase".seed_tenant_defaults(uuid, jsonb, text)
  from public, anon, authenticated;

grant execute on function "better_supabase".seed_tenant_defaults(uuid, jsonb, text) to service_role;
