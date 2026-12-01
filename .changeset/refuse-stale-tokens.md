---
"permdock": minor
---

`supabase.hook.staleTokens: 'refuse'` writes `refuse_stale_token()`, a PostgREST pre-request function that refuses a request whose token is behind the stored authorization or custom-role version. With it registered, `claimsFirst(source, { staleTokens: 'refused-by-database' })` lets a write take both versions from the token instead of reading them. Both options are off by default.
