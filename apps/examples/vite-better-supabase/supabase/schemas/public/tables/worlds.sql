-- A world is the tenant. `create_world()` inserts both rows, so no client role may insert either.
create table public.worlds (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 40),
  created_at timestamptz not null default now()
);

create table public.world_members (
  world_id uuid not null references public.worlds (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null check (role in ('owner', 'helper', 'player')),
  joined_at timestamptz not null default now(),
  primary key (world_id, user_id)
);
create index world_members_user_id_idx on public.world_members (user_id);

alter table public.worlds enable row level security;
alter table public.world_members enable row level security;

-- Supabase's default privileges grant every table to the API roles.
revoke all on public.worlds, public.world_members from anon, authenticated;
grant select, update, delete on public.worlds to authenticated;
grant select, update (role), delete on public.world_members to authenticated;

-- The browser builds its snapshot from the user's own rows, and a member sees who else plays.
create policy world_members_read on public.world_members
  for select to authenticated
  using (
    user_id = (select auth.uid())
    or world_id = any (array(select permdock.permitted_world_ids_by_permission('world.play')))
  );

-- Whoever may kick reaches the rows; the trigger of `rls.assignments` then refuses a role the
-- caller may not hand out, so a helper removes a player and no helper or owner.
create policy world_members_kick on public.world_members
  for delete to authenticated
  using (world_id = any (array(select permdock.permitted_world_ids_by_permission('world.kick'))));

create policy world_members_set_role on public.world_members
  for update to authenticated
  using (world_id = any (array(select permdock.permitted_world_ids_by_permission('world.kick'))))
  with check (world_id = any (array(select permdock.permitted_world_ids_by_permission('world.kick'))));
