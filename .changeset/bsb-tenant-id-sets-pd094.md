---
"permdock": patch
---

`authorizationProvider({ tenantIdSets: true })` lists `permitted_<tenant>_ids` in better-supabase's `permissionFilters`, so doctor BS213 counts a tenant column a write policy checks with it as pinned. PD094 now tells you to remove a block key that repeats the provider's only when the installed better-supabase reads the provider's key for that block, and says to keep it otherwise.
