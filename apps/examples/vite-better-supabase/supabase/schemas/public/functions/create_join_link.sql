-- Returns the token once. It runs as the caller, so row security and the assignment trigger
-- judge the insert.
create function public.create_join_link(p_world uuid, p_role text, p_max_uses integer default 1) returns text
language plpgsql security invoker set search_path = '' as $$
declare
  token text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  insert into public.world_join_links (world_id, role, token_hash, max_uses)
  values (p_world, p_role, sha256(convert_to(token, 'UTF8')), p_max_uses);
  return token;
end
$$;
revoke all on function public.create_join_link(uuid, text, integer) from public, anon;
grant execute on function public.create_join_link(uuid, text, integer) to authenticated;
