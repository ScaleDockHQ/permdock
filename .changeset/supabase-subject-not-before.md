---
"permdock": patch
---

`subjectFromSupabase` and `subjectFromSupabaseClient` now return the anonymous subject for claims whose `nbf` is more than 5 seconds in the future or is not a number. `auth.getClaims()` checks `exp` and the signature but not `nbf`, so a token that is not valid yet was accepted before. The 5 second tolerance is the default of `permdock/jwt`.
