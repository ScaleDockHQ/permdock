-- `topicPolicy` checks role and scope. The seat is the app's own condition, so it is the app's
-- own restrictive policy, which Postgres combines with `and`. The pattern lets every other
-- topic through, such as `authz:<uid>`.
create policy world_down_needs_seat on realtime.messages
  as restrictive for select to authenticated
  using (
    coalesce((select realtime.topic()), '') !~ '^world:[^:]+:[^:]+:down$'
    or (select app.has_live_seat((select realtime.topic())))
  );
create policy world_down_send_needs_seat on realtime.messages
  as restrictive for insert to authenticated
  with check (
    coalesce((select realtime.topic()), '') !~ '^world:[^:]+:[^:]+:down$'
    or (select app.has_live_seat((select realtime.topic())))
  );
