drop policy if exists "approval_delegations_insert" on "permdock"."approval_delegations";
create policy "approval_delegations_insert" on "permdock"."approval_delegations"
  for insert to authenticated
  with check (delegator = (select "permdock".permdock_user_id())::uuid and (tenant is null or tenant in (select m.id::text from "permdock".member_organization_ids() m(id))));

drop policy if exists "approval_delegations_update" on "permdock"."approval_delegations";
create policy "approval_delegations_update" on "permdock"."approval_delegations"
  for update to authenticated
  using (delegator = (select "permdock".permdock_user_id())::uuid)
  with check (delegator = (select "permdock".permdock_user_id())::uuid and (tenant is null or tenant in (select m.id::text from "permdock".member_organization_ids() m(id))));

drop policy if exists "approval_delegations_delete" on "permdock"."approval_delegations";
create policy "approval_delegations_delete" on "permdock"."approval_delegations"
  for delete to authenticated
  using (delegator = (select "permdock".permdock_user_id())::uuid);
