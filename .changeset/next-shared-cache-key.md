---
"permdock": minor
---

`permdock/next` adds `sharedCacheKey(permdock, permissions)`, a key for a cache entry such as `'use cache: remote'` that callers share only when they read the same rows. It binds every `principal.*` and `context.*` reference in the grants to the caller's value before the digest, and names the principal for `memberOf` and `related` conditions, so two holders of `where: { ownerId: principal.id }` get different keys.

`permdock supabase inspect` records a `form` table as `tenant` when every key its policy reads is swappable: every grant of the key is an allow of that key with no condition and no deny, so `permitted_<root>_ids(key)` answers what the by-permission helper answers. Doctor PD128 reads the same key reasons. Run `permdock supabase inspect --out` to refresh `rls.tableReads`.
