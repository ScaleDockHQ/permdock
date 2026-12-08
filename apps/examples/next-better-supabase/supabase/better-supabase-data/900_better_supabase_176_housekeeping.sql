-- better-supabase module: housekeeping
-- @bsb-block-data housekeeping
-- @bsb-hash sha256:14cd1f8a7fca6af2375fa9666e3ad239e797dfd7cf1b2f9fb568dfe0494eab6f
-- Rows and settings a schema diff doesn't capture. Run `better-supabase add --adopt`
-- after the schema migration to put them in a migration.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

insert into better_supabase.blocks (name, version, mode)
values ('housekeeping', 2, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
