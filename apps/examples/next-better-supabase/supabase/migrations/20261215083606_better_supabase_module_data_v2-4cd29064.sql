-- @bsb-migration module_data 0.111.0
-- better-supabase add --adopt: the rows and settings of organizations, sso, security-events that no data migration holds yet.

set lock_timeout = '5s';

-- organizations
insert into better_supabase.blocks (name, version, mode)
values ('organizations', 2, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();

-- sso
insert into better_supabase.blocks (name, version, mode)
values ('sso', 3, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();

-- security-events
insert into better_supabase.blocks (name, version, mode)
values ('security-events', 2, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
