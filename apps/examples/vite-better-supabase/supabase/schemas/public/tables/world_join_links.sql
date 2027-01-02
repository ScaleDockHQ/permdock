-- A link gives whoever opens it a role in a world. The table keeps the token's hash only.
create table public.world_join_links (
  id uuid primary key default gen_random_uuid(),
  world_id uuid not null references public.worlds (id) on delete cascade,
  role text not null check (role in ('owner', 'helper', 'player')),
  token_hash bytea not null unique check (octet_length(token_hash) = 32),
  created_by uuid not null default auth.uid() references auth.users (id) on delete cascade,
  max_uses integer not null default 1 check (max_uses between 1 and 100),
  uses integer not null default 0 check (uses between 0 and max_uses),
  expires_at timestamptz not null default now() + interval '7 days',
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);
create index world_join_links_world_id_idx on public.world_join_links (world_id);
create index world_join_links_created_by_idx on public.world_join_links (created_by);

alter table public.world_join_links enable row level security;

-- No client reads a hash, sets `uses` or reopens a link for other terms.
revoke all on public.world_join_links from anon, authenticated;
grant select (id, world_id, role, created_by, max_uses, uses, expires_at, revoked_at, created_at),
  insert (world_id, role, token_hash, max_uses, expires_at),
  update (revoked_at)
  on public.world_join_links to authenticated;

create policy world_join_links_read on public.world_join_links
  for select to authenticated
  using (world_id = any (array(select permdock.permitted_world_ids_by_permission('world.invite'))));

-- `rls.assignments` lists this table, so its trigger refuses a role the caller may not hand out.
create policy world_join_links_create on public.world_join_links
  for insert to authenticated
  with check (
    created_by = (select auth.uid())
    and world_id = any (array(select permdock.permitted_world_ids_by_permission('world.invite')))
  );

-- The check keeps a revoked link revoked.
create policy world_join_links_revoke on public.world_join_links
  for update to authenticated
  using (world_id = any (array(select permdock.permitted_world_ids_by_permission('world.invite'))))
  with check (
    revoked_at is not null
    and world_id = any (array(select permdock.permitted_world_ids_by_permission('world.invite')))
  );
