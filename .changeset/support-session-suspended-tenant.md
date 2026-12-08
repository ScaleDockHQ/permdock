---
"permdock": patch
---

A tenant-bound support session (`actor.tenant`) is denied `suspended` when the principal's `suspendedIn` or `disabledIn` lists the bound tenant, and `permdock.tenant(otherTenant)` under such a session denies rows of the bound tenant too, as its snapshot client does.
