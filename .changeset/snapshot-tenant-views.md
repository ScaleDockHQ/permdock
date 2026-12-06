---
"permdock": patch
---

A snapshot-backed instance returns the same instance from `tenant(id)` for the same id, so checking many permissions against one tenant builds that tenant's subject and reads once, without a cache in the app.
