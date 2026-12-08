-- better-supabase module: impersonation
-- @bsb-block-data impersonation
-- @bsb-hash sha256:1414ad5c6f66b3243dfb6865b6b4c0ccecfd513f25230520ffd7af4c1645b27f
-- Rows and settings a schema diff doesn't capture. Run `better-supabase add --adopt`
-- after the schema migration to put them in a migration.
-- Managed by `better-supabase add`; re-running it rewrites this file unless it was edited by hand.
-- Change it through `blocks` in better-supabase.config.ts and the module's SQL hooks.

insert into better_supabase.blocks (name, version, mode)
values ('impersonation', 4, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
