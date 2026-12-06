---
"permdock": minor
---

`rls.memoLifetime: 'transaction'` keeps the RLS helper memo for the whole transaction instead of one statement, keyed by a hash of the claims and, with the hook's version on, the caller's stored authorization version (read by the new `permdock_authz_version_current()`), so a server transaction that runs several statements pays for each helper once.
