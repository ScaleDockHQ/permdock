create policy "approval_delegations_live_session" on "permdock"."approval_delegations"
  as restrictive
  for all
  to "authenticated"
  using ((select better_supabase.session_active() as session_active))
  with check ((select better_supabase.session_active() as session_active));
