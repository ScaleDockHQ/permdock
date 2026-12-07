---
"permdock": minor
---

`grantedPermissions({ reachable: true })` also lists what the subject could hold on some row of a tenant: a key a role allows under a row condition, and a key a share, a relation or `authenticated()` gives once the subject holds the grant's `requires` there. `permdock rls generate` writes its SQL mirror on Supabase, `reachable_<root>_ids_by_permission(p_permission)`, and the Supabase manifest lists it. Both are a ceiling to mint credentials such as API keys against, never an access check.
