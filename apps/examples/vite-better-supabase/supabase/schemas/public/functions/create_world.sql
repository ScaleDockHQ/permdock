-- A definer function is trusted, so the assignment trigger lets it write the first owner.
create function public.create_world(p_name text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare
  me uuid := (select auth.uid());
  made uuid;
begin
  if me is null then
    raise exception 'sign in first' using errcode = '42501';
  end if;
  -- Two requests at once wait for each other here, so neither counts too few.
  perform pg_advisory_xact_lock(hashtextextended('worlds of ' || me::text, 0));
  if (select count(*) from public.world_members m where m.user_id = me and m.role = 'owner') >= 3 then
    raise exception 'a user owns at most three worlds' using errcode = '23514';
  end if;
  insert into public.worlds (name) values (btrim(p_name)) returning id into made;
  insert into public.world_members (world_id, user_id, role) values (made, me, 'owner');
  return made;
end
$$;
revoke all on function public.create_world(text) from public, anon;
grant execute on function public.create_world(text) to authenticated;
