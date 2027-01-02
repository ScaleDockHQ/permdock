-- Join links. Olga owns Harbour, Hugo helps, Pia plays, Nia, Ned and Nora are new.
begin;
create extension if not exists pgtap with schema extensions;
select extensions.plan(24);

insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-0000000000a1', 'olga@example.test'),
  ('00000000-0000-4000-8000-0000000000a2', 'hugo@example.test'),
  ('00000000-0000-4000-8000-0000000000a3', 'pia@example.test'),
  ('00000000-0000-4000-8000-0000000000a4', 'nia@example.test'),
  ('00000000-0000-4000-8000-0000000000a5', 'ned@example.test'),
  ('00000000-0000-4000-8000-0000000000a6', 'nora@example.test');
insert into public.worlds (id, name) values ('00000000-0000-4000-8000-0000000000b1', 'Harbour');
insert into public.world_members (world_id, user_id, role) values
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a1', 'owner'),
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a2', 'helper'),
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a3', 'player');

create function pg_temp.become(p_user uuid) returns void language sql as $$
  select set_config('request.jwt.claims', jsonb_build_object('sub', p_user, 'role', 'authenticated')::text, true);
$$;
-- A link `p_by` stored, written by a trusted role; the token is the label.
create function pg_temp.link(p_token text, p_role text, p_by uuid, p_uses integer default 5) returns void
language sql as $$
  insert into public.world_join_links (world_id, role, token_hash, created_by, max_uses)
  values ('00000000-0000-4000-8000-0000000000b1', p_role, sha256(convert_to(p_token, 'UTF8')), p_by, p_uses);
$$;

-- Creating.
select pg_temp.become('00000000-0000-4000-8000-0000000000a3');
set local role authenticated;
select extensions.throws_ok(
  $$select public.create_join_link('00000000-0000-4000-8000-0000000000b1', 'player')$$,
  '42501', null, 'a player creates no link'
);
reset role;

select pg_temp.become('00000000-0000-4000-8000-0000000000a2');
set local role authenticated;
select extensions.matches(
  public.create_join_link('00000000-0000-4000-8000-0000000000b1', 'player'),
  '^[0-9a-f]{64}$', 'a helper creates a player link'
);
select extensions.throws_ok(
  $$select public.create_join_link('00000000-0000-4000-8000-0000000000b1', 'helper')$$,
  '42501', null, 'a helper creates no helper link'
);
select extensions.throws_ok(
  'select token_hash from public.world_join_links', '42501', null, 'no client reads a hash'
);
select extensions.throws_ok(
  'update public.world_join_links set uses = 0', '42501', null, 'no client resets the uses'
);
reset role;

select pg_temp.become('00000000-0000-4000-8000-0000000000a1');
set local role authenticated;
select extensions.lives_ok(
  $$select public.create_join_link('00000000-0000-4000-8000-0000000000b1', 'helper')$$,
  'an owner creates a helper link'
);
select extensions.throws_ok(
  $$select public.create_join_link('00000000-0000-4000-8000-0000000000b1', 'owner')$$,
  '42501', null, 'an owner creates no owner link'
);
reset role;

-- Accepting.
select pg_temp.link('one-use', 'player', '00000000-0000-4000-8000-0000000000a2', 1);
select pg_temp.link('helper-link', 'helper', '00000000-0000-4000-8000-0000000000a1');
select pg_temp.link('owner-link', 'owner', '00000000-0000-4000-8000-0000000000a1');
select pg_temp.link('revoked', 'player', '00000000-0000-4000-8000-0000000000a1');
select pg_temp.link('expired', 'player', '00000000-0000-4000-8000-0000000000a1');
select pg_temp.link('by-hugo', 'player', '00000000-0000-4000-8000-0000000000a2');
update public.world_join_links set expires_at = now() where token_hash = sha256('expired');

select pg_temp.become('00000000-0000-4000-8000-0000000000a1');
set local role authenticated;
update public.world_join_links set revoked_at = now()
  where created_by = '00000000-0000-4000-8000-0000000000a1' and role = 'player' and expires_at > now();
select extensions.throws_ok(
  'update public.world_join_links set revoked_at = null where revoked_at is not null',
  '42501', null, 'a revoked link stays revoked'
);
reset role;

select pg_temp.become('00000000-0000-4000-8000-0000000000a3');
set local role authenticated;
select extensions.is(
  public.accept_join_link('helper-link'), '00000000-0000-4000-8000-0000000000b1'::uuid,
  'a member who opens a link gets the world'
);
reset role;
select extensions.results_eq(
  $$select role from public.world_members where user_id = '00000000-0000-4000-8000-0000000000a3'$$,
  array['player'], 'keeps the role they hold'
);
select extensions.results_eq(
  $$select uses from public.world_join_links where token_hash = sha256('helper-link')$$,
  array[0], 'and uses nothing up'
);

select pg_temp.become('00000000-0000-4000-8000-0000000000a4');
set local role authenticated;
select extensions.is(
  public.accept_join_link('one-use'), '00000000-0000-4000-8000-0000000000b1'::uuid, 'a new user joins'
);
select extensions.lives_ok($$select public.accept_join_link('one-use')$$, 'and may open the full link again');
reset role;
select extensions.results_eq(
  $$select role from public.world_members where user_id = '00000000-0000-4000-8000-0000000000a4'$$,
  array['player'], 'with the role of the link'
);

select pg_temp.become('00000000-0000-4000-8000-0000000000a5');
set local role authenticated;
select extensions.throws_ok($$select public.accept_join_link('one-use')$$, '22023', 'this link does not work', 'a full link fails');
select extensions.throws_ok($$select public.accept_join_link('nothing')$$, '22023', 'this link does not work', 'an unknown link fails');
select extensions.throws_ok($$select public.accept_join_link(null)$$, '22023', 'this link does not work', 'no token fails');
select extensions.throws_ok($$select public.accept_join_link('revoked')$$, '22023', 'this link does not work', 'a revoked link fails');
select extensions.throws_ok($$select public.accept_join_link('expired')$$, '22023', 'this link does not work', 'an expired link fails');
select extensions.throws_ok(
  $$select public.accept_join_link('owner-link')$$, '22023', 'this link does not work',
  'an owner link a trusted role wrote fails'
);
reset role;

-- The creator loses the right to hand the role out.
update public.world_members set role = 'player' where user_id = '00000000-0000-4000-8000-0000000000a2';
set local role authenticated;
select extensions.throws_ok(
  $$select public.accept_join_link('by-hugo')$$, '22023', 'this link does not work',
  'a link stops when its creator is demoted'
);
reset role;
update public.world_members set role = 'helper' where user_id = '00000000-0000-4000-8000-0000000000a2';
set local role authenticated;
select extensions.lives_ok($$select public.accept_join_link('by-hugo')$$, 'and works again after a promotion');
reset role;
delete from public.world_members where user_id = '00000000-0000-4000-8000-0000000000a2';
select pg_temp.become('00000000-0000-4000-8000-0000000000a6');
set local role authenticated;
select extensions.throws_ok(
  $$select public.accept_join_link('by-hugo')$$, '22023', 'this link does not work',
  'a link stops when its creator is removed'
);
select extensions.is_empty('select 1 from public.world_members', 'and the caller joined nothing');
reset role;

select * from extensions.finish();
rollback;
