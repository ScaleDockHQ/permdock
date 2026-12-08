-- RLS and the token hook on two organizations: Alice owns Acme, Bob views Acme,
-- Carol owns Globex. Each check runs with the claims the hook mints for that user.
begin;
create extension if not exists pgtap with schema extensions;
select extensions.plan(14);

insert into auth.users (id, email) values
  ('00000000-0000-4000-8000-0000000000a1', 'alice@example.test'),
  ('00000000-0000-4000-8000-0000000000a2', 'bob@example.test'),
  ('00000000-0000-4000-8000-0000000000a3', 'carol@example.test');
insert into public.organizations (id, name) values
  ('00000000-0000-4000-8000-0000000000b1', 'Acme'),
  ('00000000-0000-4000-8000-0000000000b2', 'Globex');
insert into public.organization_members (organization_id, user_id, role) values
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a1', 'owner'),
  ('00000000-0000-4000-8000-0000000000b1', '00000000-0000-4000-8000-0000000000a2', 'viewer'),
  ('00000000-0000-4000-8000-0000000000b2', '00000000-0000-4000-8000-0000000000a3', 'owner');
insert into public.projects (organization_id, name) values
  ('00000000-0000-4000-8000-0000000000b1', 'Acme launch'),
  ('00000000-0000-4000-8000-0000000000b2', 'Globex audit');

-- What Supabase Auth would put in the token after the hook ran.
create function pg_temp.claims_for(p_user uuid) returns jsonb language sql as $$
  select permdock.custom_access_token_hook(jsonb_build_object(
    'user_id', p_user,
    'authentication_method', 'password',
    'claims', jsonb_build_object('sub', p_user, 'role', 'authenticated')
  )) -> 'claims'
$$;

-- Runs the next statements as `authenticated` with the user's claims, as PostgREST does.
create function pg_temp.become(p_user uuid) returns void language sql as $$
  select set_config('request.jwt.claims', pg_temp.claims_for(p_user)::text, true);
$$;

select extensions.ok(
  (select relrowsecurity from pg_class where oid = 'public.projects'::regclass),
  'projects has row level security'
);
select extensions.ok(
  not has_table_privilege('authenticated', 'permdock.role_permissions', 'select'),
  'authenticated cannot read permdock.role_permissions'
);
select extensions.is(
  pg_temp.claims_for('00000000-0000-4000-8000-0000000000a1') ->> 'tenant_id',
  '00000000-0000-4000-8000-0000000000b1',
  'the hook names the only organization of a user who stored none'
);
select extensions.is(
  jsonb_typeof(pg_temp.claims_for('00000000-0000-4000-8000-0000000000a1') -> 'memberships'),
  'object',
  'the hook writes the compact memberships claim'
);

-- Alice owns Acme.
select pg_temp.become('00000000-0000-4000-8000-0000000000a1');
set local role authenticated;
select extensions.results_eq(
  'select name from public.projects',
  array['Acme launch'],
  'an owner reads her organization''s projects and no other'
);
select extensions.lives_ok(
  $$insert into public.projects (organization_id, name) values ('00000000-0000-4000-8000-0000000000b1', 'Acme second')$$,
  'an owner creates a project in her organization'
);
select extensions.throws_ok(
  $$insert into public.projects (organization_id, name) values ('00000000-0000-4000-8000-0000000000b2', 'Not mine')$$,
  '42501',
  null,
  'an owner cannot create a project in another organization'
);
select extensions.throws_ok(
  $$select permdock.custom_access_token_hook('{"user_id": "00000000-0000-4000-8000-0000000000a1", "claims": {}}')$$,
  '42501',
  null,
  'only the auth server runs the token hook'
);
reset role;

-- Bob views Acme.
select pg_temp.become('00000000-0000-4000-8000-0000000000a2');
set local role authenticated;
select extensions.is(
  (select count(*)::int from public.projects),
  2,
  'a viewer reads his organization''s projects'
);
select extensions.is_empty(
  $$update public.projects set name = 'renamed' returning id$$,
  'a viewer updates nothing'
);
reset role;

-- Carol owns Globex only.
select pg_temp.become('00000000-0000-4000-8000-0000000000a3');
set local role authenticated;
select extensions.results_eq(
  'select name from public.projects',
  array['Globex audit'],
  'a member of another organization reads none of Acme''s projects'
);
select extensions.is_empty(
  $$delete from public.projects where organization_id = '00000000-0000-4000-8000-0000000000b1' returning id$$,
  'she deletes nothing in Acme'
);
reset role;

-- Anonymous callers have no grant on the tenant table.
select set_config('request.jwt.claims', '{"role": "anon"}', true);
set local role anon;
select extensions.throws_ok('select 1 from public.projects', '42501', null, 'anon has no grant on projects');
reset role;

-- The wrappers PostgREST serves are revoked from client roles.
select extensions.ok(
  not has_function_privilege('authenticated', 'public.permdock_subject_for(uuid)', 'execute'),
  'authenticated cannot call permdock_subject_for'
);

select * from extensions.finish();
rollback;
