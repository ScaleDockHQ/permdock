-- Joins the caller to the link's world and returns the world. The assignment trigger trusts a
-- definer function, so this function asks the same question for the link's creator.
create function public.accept_join_link(p_token text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare
  me uuid := (select auth.uid());
  link public.world_join_links%rowtype;
begin
  if me is null then
    raise exception 'sign in first' using errcode = '42501';
  end if;
  -- The lock makes two people wait for each other on the last use.
  select * into link from public.world_join_links l
  where l.token_hash = sha256(convert_to(p_token, 'UTF8'))
  for update;
  if link.id is null
    or link.revoked_at is not null
    or link.expires_at <= now()
    or link.role = 'owner'
    or not permdock.permdock_can_assign_any_for(
      link.created_by, link.role, link.world_id, 'world', link.world_id::text
    ) then
    -- One answer for every reason, so a caller learns nothing about a link.
    raise exception 'this link does not work' using errcode = '22023';
  end if;
  -- A member keeps the role they hold and uses nothing up, also on a link that is full.
  if exists (
    select 1 from public.world_members m where m.world_id = link.world_id and m.user_id = me
  ) then
    return link.world_id;
  end if;
  if link.uses >= link.max_uses then
    raise exception 'this link does not work' using errcode = '22023';
  end if;
  insert into public.world_members (world_id, user_id, role)
  values (link.world_id, me, link.role)
  on conflict (world_id, user_id) do nothing;
  if found then
    update public.world_join_links l set uses = l.uses + 1 where l.id = link.id;
  end if;
  return link.world_id;
end
$$;
revoke all on function public.accept_join_link(text) from public, anon;
grant execute on function public.accept_join_link(text) to authenticated;
