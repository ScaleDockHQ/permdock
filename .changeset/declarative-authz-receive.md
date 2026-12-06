---
"permdock": minor
---

`supabase.hook.broadcast.receivePolicy` takes `"declarative"`, which keeps the `permdock_authz_version_receive` Realtime policy in the hook file as a plain `create policy` under pg-delta, instead of writing it to `supabase/service/realtime/authz.sql`.
