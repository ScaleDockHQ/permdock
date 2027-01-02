-- Takes or keeps the caller's seat on a map for a minute. A definer function passes row
-- security, so it asks for `world.play` itself.
create function public.take_seat(p_world uuid, p_map text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if p_world is null
    or not p_world = any (array(select permdock.permitted_world_ids_by_permission('world.play'))) then
    raise exception 'not a member of this world' using errcode = '42501';
  end if;
  insert into app.world_seats (world_id, map, user_id, live_until)
  values (p_world, p_map, (select auth.uid()), now() + interval '1 minute')
  on conflict (world_id, map, user_id) do update set live_until = excluded.live_until;
end
$$;
revoke all on function public.take_seat(uuid, text) from public, anon;
grant execute on function public.take_seat(uuid, text) to authenticated;
