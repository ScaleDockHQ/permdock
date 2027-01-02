create table public.classes (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 40)
);

-- Who teaches a class: the memberships table of the `teacher` role.
create table public.class_teachers (
  class_id uuid not null references public.classes (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role text not null default 'teacher' check (role = 'teacher'),
  primary key (class_id, user_id)
);
create index class_teachers_user_id_idx on public.class_teachers (user_id);

-- A pupil holds no role. The row links a child to a class and nothing more.
create table public.class_pupils (
  class_id uuid not null references public.classes (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  primary key (class_id, user_id)
);
create index class_pupils_user_id_idx on public.class_pupils (user_id);

create table public.lessons (
  id uuid primary key default gen_random_uuid(),
  class_id uuid not null references public.classes (id) on delete cascade,
  title text not null check (char_length(title) between 1 and 60),
  missions text[] not null check (cardinality(missions) between 1 and 12),
  is_open boolean not null default false
);
create index lessons_class_id_idx on public.lessons (class_id);
create unique index lessons_one_open on public.lessons (class_id) where is_open;

create table public.mission_results (
  id uuid primary key default gen_random_uuid(),
  world_id uuid not null references public.worlds (id) on delete cascade,
  user_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  mission text not null check (mission ~ '^[a-z0-9-]{2,40}$'),
  finished_at timestamptz not null default now(),
  unique (world_id, user_id, mission)
);
create index mission_results_user_id_idx on public.mission_results (user_id);

alter table public.class_teachers enable row level security;
alter table public.class_pupils enable row level security;
revoke all on public.class_teachers, public.class_pupils from anon, authenticated;
grant select on public.class_teachers, public.class_pupils to authenticated;

-- No client adds a pupil: a teacher who could add any user id could read that user's progress.
-- A backend, or a function the pupil calls with a class code, writes these rows.
create policy class_teachers_read on public.class_teachers
  for select to authenticated using (user_id = (select auth.uid()));
create policy class_pupils_read on public.class_pupils
  for select to authenticated
  using (
    user_id = (select auth.uid())
    or class_id in (
      select t.class_id from public.class_teachers t where t.user_id = (select auth.uid())
    )
  );

-- A lesson limits what a pupil may hand in. It gives nothing, so it is a restrictive policy
-- beside the generated one.
create policy mission_results_in_open_lesson on public.mission_results
  as restrictive for insert to authenticated
  with check ((select app.mission_open(mission)));
