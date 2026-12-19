create policy "approval_delegations_delete_read_only_actors" on "permdock"."approval_delegations"
  as restrictive
  for delete
  to "authenticated"
  using ((select permdock.permdock_actor_may_write() as permdock_actor_may_write));

create policy "approval_delegations_insert_read_only_actors" on "permdock"."approval_delegations"
  as restrictive
  for insert
  to "authenticated"
  with check ((select permdock.permdock_actor_may_write() as permdock_actor_may_write));

create policy "approval_delegations_update_read_only_actors" on "permdock"."approval_delegations"
  as restrictive
  for update
  to "authenticated"
  using ((select permdock.permdock_actor_may_write() as permdock_actor_may_write))
  with check ((select permdock.permdock_actor_may_write() as permdock_actor_may_write));
