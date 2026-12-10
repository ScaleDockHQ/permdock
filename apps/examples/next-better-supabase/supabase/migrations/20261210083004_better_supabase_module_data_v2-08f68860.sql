-- @bsb-migration module_data 0.107.0
-- better-supabase add --adopt: the rows and settings of automations that no data migration holds yet.

set lock_timeout = '5s';

-- automations
insert into better_supabase.blocks (name, version, mode)
values ('automations', 3, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
