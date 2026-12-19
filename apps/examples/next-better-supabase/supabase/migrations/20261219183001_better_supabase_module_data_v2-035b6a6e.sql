-- @bsb-migration module_data 0.118.0
-- better-supabase add --adopt: the rows and settings of usage that no data migration holds yet.

set lock_timeout = '5s';

-- usage
insert into better_supabase.blocks (name, version, mode)
values ('usage', 10, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
