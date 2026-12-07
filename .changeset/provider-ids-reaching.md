---
"permdock": minor
---

`authorizationProvider` fills better-supabase's `functions.idsReaching` from `reachable_<root>_ids_by_permission` at the root scope, so better-supabase's API key scope check accepts a key the creator reaches through a share. It needs better-supabase 0.99.0 or later to take effect.
