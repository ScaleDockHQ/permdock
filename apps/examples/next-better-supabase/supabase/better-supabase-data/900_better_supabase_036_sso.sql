-- better-supabase module: sso
-- @bsb-block-data sso
-- @bsb-hash sha256:cdb167eb38be2ace8549df92c573ebc5a4c55a33f05d4c4ffcd77c4a4e8db9c1
-- Rows and settings a schema diff doesn't capture. Run `better-supabase add --adopt`
-- after the schema migration to put them in a migration.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

insert into better_supabase.blocks (name, version, mode)
values ('sso', 3, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
