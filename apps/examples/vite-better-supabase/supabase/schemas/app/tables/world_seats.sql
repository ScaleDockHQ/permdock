-- Who is on which map now. Only the functions below touch it.
create table app.world_seats (
  world_id uuid not null references public.worlds (id) on delete cascade,
  map text not null check (map ~ '^[a-z0-9-]{1,40}$'),
  user_id uuid not null references auth.users (id) on delete cascade,
  live_until timestamptz not null,
  primary key (world_id, map, user_id)
);
create index world_seats_user_id_idx on app.world_seats (user_id);
alter table app.world_seats enable row level security;
