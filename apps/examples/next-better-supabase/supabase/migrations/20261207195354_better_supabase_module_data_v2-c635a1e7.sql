-- better-supabase add --adopt: the rows and settings of audit, impersonation that no data migration holds yet.

set lock_timeout = '5s';

-- audit
insert into better_supabase.blocks (name, version, mode)
values ('audit', 17, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();

-- impersonation
insert into better_supabase.blocks (name, version, mode)
values ('impersonation', 4, 'managed')
on conflict (name) do update
  set version = excluded.version, mode = excluded.mode, updated_at = now();
