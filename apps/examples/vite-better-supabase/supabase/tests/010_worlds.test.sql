-- Who may do what in a world. Olga owns Harbour, Hugo helps, Pia and Pim play, Odd is outside.
begin;
create extension if not exists pgtap with schema extensions;
select extensions.plan(20);

insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-0000000000a1', 'olga@example.test'),
  ('00000000-0000-4000-8000-0000000000a2', 'hugo@example.test'),
  ('00000000-0000-4000-8000-0000000000a3', 'pia@example.test'),
  ('00000000-0000-4000-8000-0000000000a4', 'pim@example.test'),
  ('00000000-0000-4000-8000-0000000000a5', 'odd@example.test'),
  ('00000000-0000-4000-8000-0000000000a6', 'hanna@example.test');
insert into public.worlds (id, name) values
  ('00000000-0000-4000-8000-0000000000b1', 'Harbour');
insert into public.world_members (world_id, user_id, role) values
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a1', 'owner'),
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a2', 'helper'),
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a6', 'helper'),
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a3', 'player'),
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a4', 'player');

-- Runs the next statements as `authenticated` with the claims the hook mints, as PostgREST does.
create function pg_temp.become(p_user uuid) returns void language sql as $$
  select set_config('request.jwt.claims', (permdock.custom_access_token_hook(jsonb_build_object(
    'user_id', p_user,
    'authentication_method', 'password',
    'claims', jsonb_build_object('sub', p_user, 'role', 'authenticated')
  )) -> 'claims')::text, true);
$$;

-- An outsider.
select pg_temp.become('00000000-0000-4000-8000-0000000000a5');
set local role authenticated;
select extensions.is_empty('select 1 from public.worlds', 'an outsider reads no world');
select extensions.is_empty('select 1 from public.world_members', 'an outsider reads no member');
select extensions.throws_ok(
  $$insert into public.world_members (world_id, user_id, role)
    values ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a5', 'player')$$,
  '42501', null, 'nobody inserts a membership directly'
);
select extensions.throws_ok(
  $$insert into public.worlds (name) values ('Free')$$,
  '42501', null, 'nobody inserts a world directly'
);

-- create_world(): three at most.
select extensions.lives_ok($$select public.create_world('One')$$, 'a user creates a world');
select extensions.results_eq(
  'select role from public.world_members', array['owner'], 'and owns it'
);
select public.create_world('Two');
select public.create_world('Three');
select extensions.throws_ok(
  $$select public.create_world('Four')$$, '23514', null, 'a fourth world is refused'
);
reset role;

-- A player.
select pg_temp.become('00000000-0000-4000-8000-0000000000a3');
set local role authenticated;
select extensions.results_eq(
  'select name from public.worlds', array['Harbour'], 'a player reads the world'
);
select extensions.is_empty(
  $$update public.worlds set name = 'Mine' returning 1$$, 'a player renames nothing'
);
select extensions.is_empty(
  $$delete from public.world_members where role = 'player' returning 1$$, 'a player kicks nobody'
);
select extensions.is_empty('delete from public.worlds returning 1', 'a player deletes nothing');
reset role;

-- A helper.
select pg_temp.become('00000000-0000-4000-8000-0000000000a2');
set local role authenticated;
select extensions.isnt_empty(
  $$update public.worlds set name = 'Haven' returning 1$$, 'a helper renames the world'
);
select extensions.isnt_empty(
  $$delete from public.world_members where user_id = '00000000-0000-4000-8000-0000000000a4' returning 1$$,
  'a helper kicks a player'
);
select extensions.throws_ok(
  $$delete from public.world_members where user_id = '00000000-0000-4000-8000-0000000000a6'$$,
  '42501', null, 'a helper kicks no helper'
);
select extensions.throws_ok(
  $$update public.world_members set role = 'owner' where user_id = '00000000-0000-4000-8000-0000000000a2'$$,
  '42501', null, 'a helper does not make herself owner'
);
select extensions.throws_ok(
  $$update public.world_members set role = 'helper' where user_id = '00000000-0000-4000-8000-0000000000a3'$$,
  '42501', null, 'a helper makes nobody helper'
);
select extensions.is_empty('delete from public.worlds returning 1', 'a helper deletes no world');
reset role;

-- The owner.
select pg_temp.become('00000000-0000-4000-8000-0000000000a1');
set local role authenticated;
select extensions.isnt_empty(
  $$update public.world_members set role = 'helper' where user_id = '00000000-0000-4000-8000-0000000000a3' returning 1$$,
  'an owner makes a player helper'
);
select extensions.throws_ok(
  $$update public.world_members set role = 'owner' where user_id = '00000000-0000-4000-8000-0000000000a3'$$,
  '42501', null, 'an owner hands out no ownership'
);
select extensions.isnt_empty(
  $$delete from public.worlds returning 1$$, 'an owner deletes the world with its members'
);
-- The last-owner rule is a deferred constraint: run it now.
set constraints all immediate;
reset role;

select * from extensions.finish();
rollback;
