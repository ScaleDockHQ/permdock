-- better-supabase module: api-keys
-- @bsb-block-data api-keys
-- @bsb-hash sha256:e1bbb6ef076b5bf27b8cc588382bb563e20530ba9bb26562b6d286ee18aca31e
-- Rows and settings a schema diff doesn't capture. Run `better-supabase add --adopt`
-- after the schema migration to put them in a migration.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

insert into better_supabase.blocks (name, version, mode)
values ('api-keys', 5, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
