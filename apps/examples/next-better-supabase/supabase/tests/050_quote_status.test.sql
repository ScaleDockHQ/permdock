-- Quote writes follow status: a draft can be deleted, a sent quote cannot.
-- Deleting also needs a session that completed an MFA step: the policy's
-- `supabaseMfa()` grantee compiles into `permdock_assurance_met`, which reads
-- `aal` from the token.
begin;
select extensions.plan(4);

select tests.authenticate_as(
  '00000000-0000-4000-8000-0000000000a1',
  '{"aal": "aal2", "amr": [{"method": "password", "timestamp": 1764662400}, {"method": "totp", "timestamp": 1764662460}]}'
);

update public.quotes
set status = 'sent'
where id = '00000000-0000-4000-8000-0000000000f1';

with deleted as (
  delete from public.quotes
  where id = '00000000-0000-4000-8000-0000000000f1'
  returning 1
)
select extensions.is(
  (select count(*)::int from deleted),
  0,
  'an owner cannot delete a sent quote'
);

select extensions.ok(
  (select permdock.permdock_assurance_met(array['aal2']::text[], null::text[], null::integer)),
  'an aal2 token meets supabaseMfa()'
);

-- The same owner at aal1, as right after a password sign-in.
select tests.authenticate_as(
  '00000000-0000-4000-8000-0000000000a1',
  '{"aal": "aal1", "amr": [{"method": "password", "timestamp": 1764662400}]}'
);

with deleted as (
  delete from public.quotes
  where id = '00000000-0000-4000-8000-0000000000f2'
  returning 1
)
select extensions.is(
  (select count(*)::int from deleted),
  0,
  'an owner at aal1 cannot delete a draft quote'
);

select tests.authenticate_as(
  '00000000-0000-4000-8000-0000000000a1',
  '{"aal": "aal2", "amr": [{"method": "password", "timestamp": 1764662400}, {"method": "totp", "timestamp": 1764662460}]}'
);

with deleted as (
  delete from public.quotes
  where id = '00000000-0000-4000-8000-0000000000f2'
  returning 1
)
select extensions.is(
  (select count(*)::int from deleted),
  1,
  'an owner at aal2 can delete a draft quote'
);

select * from extensions.finish();
rollback;
