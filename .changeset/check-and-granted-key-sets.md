---
"permdock": minor
---

`permdock.check(permission, { tenant?, data? })` decides once and answers `{ outcome, decision }`, with `outcome` an `AccessOutcome` classified by membership: `no-tenant` for a tenant permission checked without a tenant, `no-membership` in a tenant the subject is not a member of, and `denied` for a member without the grant. Two new `definePolicy` options feed it: `memberVia` lists the membership `via` values that count as membership, and `selfData` gives a permission on the subject's own row, such as `profile.update`, its row from the principal. A permission only global roles allow, or one `selfData` covers, is checked without a tenant. On `permdock/pdp`, `check` answers a promise.

`permdock.grantedKeySets({ tenants?, scope? })` lists the keys `check` grants without a row in each tenant and without one, as plain JSON with each distinct list stored once. The new client entry `permdock/keys` reads it with no run-time import: `grantedKeysFor(sets, tenant).has(permission)` compares a handle by key, and `isGrantedKeySets` checks JSON that crossed the network.
