---
"permdock": patch
---

`getPermDock` with `instances` now reads the user's authorization version and the tenant's custom-role version at the same time when it builds the cache key, so the PostgREST source sends them as one `authz_versions_for` call and a write pays one round trip instead of two.
