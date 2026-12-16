-- @bsb-migration module_data 0.113.0
-- better-supabase add --adopt: the rows and settings of api-keys, sso that no data migration holds yet.

set lock_timeout = '5s';

-- api-keys
insert into better_supabase.blocks (name, version, mode)
values ('api-keys', 6, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();

-- sso
insert into better_supabase.blocks (name, version, mode)
values ('sso', 4, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
