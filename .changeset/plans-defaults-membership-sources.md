---
"permdock": minor
---

`permdock` adds `default` and `excludedBy` to `definePlans` (honoured in process, in `grantedKeySets`, and in generated `tenants_with_plan`), and `permdock/supabase` adds a `plans` option on `junctionMembershipSource` and `tableMembershipSource` to populate `Membership.plans` in `database` mode.
