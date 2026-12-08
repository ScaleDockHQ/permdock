-- better-supabase add --adopt: the rows and settings of housekeeping that no data migration holds yet.

set lock_timeout = '5s';

-- housekeeping
insert into better_supabase.blocks (name, version, mode)
values ('housekeeping', 2, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
