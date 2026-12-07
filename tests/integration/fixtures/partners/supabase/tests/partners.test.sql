begin;

select plan(20);

-- 1-3: Pat (partner_owner of P1) sees P1, manages T1 and T2, holds no org permissions
set local role authenticated;
select set_config('request.jwt.claims', jsonb_build_object(
  'sub', '30000000-0000-4000-8000-000000000001',
  'role', 'authenticated'
)::text, true);

select bag_eq(
  $$select permdock.permitted_partner_ids('partner.tenant.read')$$,
  $$values ('10000000-0000-4000-8000-000000000001'::uuid)$$,
  'Pat holds partner.tenant.read on P1'
);

select bag_eq(
  $$select permdock.managed_organization_ids('partner.tenant.read')$$,
  $$values ('20000000-0000-4000-8000-000000000001'::uuid), ('20000000-0000-4000-8000-000000000002'::uuid)$$,
  'Pat manages T1 and T2, not unmanaged T3'
);

select is(
  (select count(*)::int from permdock.permitted_organization_ids('invoice.read')),
  0,
  'Pat has no organization permissions'
);

-- 4-5: Pat reads nothing from invoices; managed_organization_rows returns only listed columns
select is(
  (select count(*)::int from public.invoices),
  0,
  'Pat reads zero tenant invoice rows'
);

select is(
  (
    select coalesce(bool_and(
      (select array_agg(k order by k) from jsonb_object_keys(r) k)
        = array['created_at', 'id', 'name', 'partner_id', 'slug']
    ), false)
    from permdock.managed_organization_rows('partner.tenant.read') r
  ),
  true,
  'managed_organization_rows returns only the fixed column list (no secret_billing_note)'
);

-- 6-8: partner.user.impersonate is interactiveOnly: denied under api_key, client_id and act
select set_config('request.jwt.claims', jsonb_build_object(
  'sub', '30000000-0000-4000-8000-000000000001',
  'role', 'authenticated',
  'api_key', jsonb_build_object('id', 'k1')
)::text, true);

select is(
  (select count(*)::int from permdock.permitted_partner_ids('partner.user.impersonate')),
  0,
  'partner.user.impersonate denied under api_key'
);

select set_config('request.jwt.claims', jsonb_build_object(
  'sub', '30000000-0000-4000-8000-000000000001',
  'role', 'authenticated',
  'client_id', 'oauth-client-1'
)::text, true);

select is(
  (select count(*)::int from permdock.permitted_partner_ids('partner.user.impersonate')),
  0,
  'partner.user.impersonate denied under client_id'
);

select set_config('request.jwt.claims', jsonb_build_object(
  'sub', '30000000-0000-4000-8000-000000000001',
  'role', 'authenticated',
  'act', jsonb_build_object('sub', '30000000-0000-4000-8000-000000000004', 'kind', 'support', 'session_id', '50000000-0000-4000-8000-000000000001')
)::text, true);

select is(
  (select count(*)::int from permdock.permitted_partner_ids('partner.user.impersonate')),
  0,
  'partner.user.impersonate denied under act'
);

-- 9-11: permdock_can_assign for Pat and Root
select set_config('request.jwt.claims', jsonb_build_object(
  'sub', '30000000-0000-4000-8000-000000000001',
  'role', 'authenticated'
)::text, true);

select is(
  permdock.permdock_can_assign('partner_admin', '10000000-0000-4000-8000-000000000001'),
  true,
  'Pat (partner_owner) can assign partner_admin at P1'
);

select is(
  permdock.permdock_can_assign('partner_owner', '10000000-0000-4000-8000-000000000001'),
  false,
  'Pat (partner_owner) cannot assign partner_owner'
);

select set_config('request.jwt.claims', jsonb_build_object(
  'sub', '30000000-0000-4000-8000-000000000004',
  'role', 'authenticated'
)::text, true);

select is(
  permdock.permdock_can_assign('partner_owner', '10000000-0000-4000-8000-000000000001'),
  true,
  'Root (platform_admin) can assign partner_owner at P1'
);

-- 12-13: authz_ver rises on partner_members insert and organizations.partner_id update
reset role;
create temp table _ver_before as
select
  permdock.authz_version_for('30000000-0000-4000-8000-000000000005'::uuid) as new_member_v,
  permdock.authz_version_for('30000000-0000-4000-8000-000000000001'::uuid) as pat_v;

insert into public.partner_members (partner_id, user_id, role)
values ('10000000-0000-4000-8000-000000000001', '30000000-0000-4000-8000-000000000005', 'partner_support');

select ok(
  permdock.authz_version_for('30000000-0000-4000-8000-000000000005'::uuid) > (select new_member_v from _ver_before),
  'authz_ver rises after insert into partner_members'
);

update public.organizations
set partner_id = null
where id = '20000000-0000-4000-8000-000000000002';

select ok(
  permdock.authz_version_for('30000000-0000-4000-8000-000000000001'::uuid) > (select pat_v from _ver_before),
  'authz_ver rises for partner members after organizations.partner_id update'
);

-- Restore T2 partner_id
update public.organizations
set partner_id = '10000000-0000-4000-8000-000000000001'
where id = '20000000-0000-4000-8000-000000000002';

-- 14-18: Support session (Uma as Sam) bound to T1 with session_kind = reseller_support
set local role authenticated;
select set_config('request.jwt.claims', jsonb_build_object(
  'sub', '30000000-0000-4000-8000-000000000003',
  'role', 'authenticated',
  'act', jsonb_build_object(
    'sub', '30000000-0000-4000-8000-000000000002',
    'kind', 'support',
    'session_id', '50000000-0000-4000-8000-000000000001',
    'session_kind', 'reseller_support',
    'tenant_id', '20000000-0000-4000-8000-000000000001',
    'grant_ref', 'partners/10000000-0000-4000-8000-000000000001'
  )
)::text, true);

select bag_eq(
  $$select permdock.permitted_organization_ids('invoice.read')$$,
  $$values ('20000000-0000-4000-8000-000000000001'::uuid)$$,
  'Uma as Sam sees only T1 (not T3) in permitted_organization_ids'
);

select bag_eq(
  $$select permdock.member_organization_ids()$$,
  $$values ('20000000-0000-4000-8000-000000000001'::uuid)$$,
  'Uma as Sam sees only T1 (not T3) in member_organization_ids'
);

select bag_eq(
  $$select permdock.permitted_invoice_rows('invoice.read')$$,
  $$values ('40000000-0000-4000-8000-000000000001'::uuid)$$,
  'Uma as Sam sees only T1 invoice in permitted_invoice_rows'
);

select is(
  permdock.permdock_has('platform.audit'),
  false,
  'Uma as Sam loses global grants during tenant-bound support session'
);

select is(
  (select count(*)::int from permdock.permitted_organization_ids('billing.manage')),
  0,
  'billing.manage is forbidden under reseller_support session kind'
);

-- invoice write in T1 succeeds
update public.invoices set amount_cents = 2000 where id = '40000000-0000-4000-8000-000000000001';

-- 19-20: Ending the support session row denies T1 and keeps global grants false on next statement
reset role;
update public.support_sessions
set ended_at = now()
where id = '50000000-0000-4000-8000-000000000001';

set local role authenticated;
select set_config('request.jwt.claims', jsonb_build_object(
  'sub', '30000000-0000-4000-8000-000000000003',
  'role', 'authenticated',
  'act', jsonb_build_object(
    'sub', '30000000-0000-4000-8000-000000000002',
    'kind', 'support',
    'session_id', '50000000-0000-4000-8000-000000000001',
    'session_kind', 'reseller_support',
    'tenant_id', '20000000-0000-4000-8000-000000000001',
    'grant_ref', 'partners/10000000-0000-4000-8000-000000000001'
  )
)::text, true);

select is(
  (select count(*)::int from permdock.permitted_organization_ids('invoice.read')),
  0,
  'Ended support session returns nothing in T1'
);

select is(
  permdock.permdock_has('platform.audit'),
  false,
  'Ended support session keeps global grants false'
);

select * from finish();
rollback;
