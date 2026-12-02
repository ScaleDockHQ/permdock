---
"permdock": patch
---

`permdock rls verify --introspect` no longer reports `condition-blind` for a policy that `rls generate` wrote for an `assurance()` grantee such as `supabaseMfa()`: the `permdock_assurance_met()` call joined to the helper call by `and` now counts as covering the grant, and a policy without it, or with it joined by `or`, is still reported.
