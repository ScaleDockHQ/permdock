-- Whether the caller holds a live seat on the map a `world:{worldId}:{map}:down` topic names.
create function app.has_live_seat(p_topic text) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from app.world_seats s
    where s.user_id = (select auth.uid())
      -- Casting the topic, not the column, keeps the index; another shape answers no row.
      and s.world_id = case
        when split_part(p_topic, ':', 2) ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        then split_part(p_topic, ':', 2)::uuid
      end
      and s.map = split_part(p_topic, ':', 3)
      and s.live_until > now()
  )
$$;
revoke all on function app.has_live_seat(text) from public;
grant execute on function app.has_live_seat(text) to authenticated;
