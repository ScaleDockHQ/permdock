-- The pupils in the classes the caller teaches.
create function app.my_pupil_ids() returns setof uuid
language sql stable security definer set search_path = '' as $$
  select p.user_id
  from public.class_teachers t
  join public.class_pupils p on p.class_id = t.class_id
  where t.user_id = (select auth.uid())
$$;

-- The classes the caller is a pupil in.
create function app.my_class_ids() returns setof uuid
language sql stable security definer set search_path = '' as $$
  select p.class_id from public.class_pupils p where p.user_id = (select auth.uid())
$$;

-- Whether the caller may hand in a mission now: always without an open lesson, and otherwise
-- only the missions of an open lesson in one of their classes.
create function app.mission_open(p_mission text) returns boolean
language sql stable security definer set search_path = '' as $$
  select coalesce(bool_or(p_mission = any (l.missions)), true)
  from public.class_pupils p
  join public.lessons l on l.class_id = p.class_id and l.is_open
  where p.user_id = (select auth.uid())
$$;

revoke all on function app.my_pupil_ids(), app.my_class_ids(), app.mission_open(text) from public;
grant execute on function app.my_pupil_ids(), app.my_class_ids(), app.mission_open(text) to authenticated;
