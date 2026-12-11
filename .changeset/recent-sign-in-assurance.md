---
"permdock": minor
---

`permdock/supabase` adds `supabaseRecentSignIn({ maxAge })`, an assurance grantee that a session meets when the user signed in with any method in the last `maxAge` seconds. On the supabase dialect, `permitted_<scope>_ids_by_permission`, `permdock_has_permission` and `permitted_<scope>_permission_keys` now check an allow whose only condition is an assurance grantee against the caller's token, so better-supabase's `member_can` answers for it, and the catalog marks such a key `rowConditions: false`. Their `_for` forms leave such an allow out, and the `p_conditioned` overload no longer lists it without the check.
