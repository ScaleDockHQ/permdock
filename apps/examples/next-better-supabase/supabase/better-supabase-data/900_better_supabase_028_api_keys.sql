-- better-supabase module: api-keys
-- @bsb-block-data api-keys
-- @bsb-hash sha256:fb9b6238b6ac3e3f67980ec0e21c26df9f156397ea22b17d6d191a26c89c0fdf
-- Rows and settings a schema diff doesn't capture. Run `better-supabase add --adopt`
-- after the schema migration to put them in a migration.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

insert into better_supabase.blocks (name, version, mode)
values ('api-keys', 6, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
