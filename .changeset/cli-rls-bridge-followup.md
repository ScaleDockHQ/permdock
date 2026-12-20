---
"permdock": patch
---

`permdock/cli` retains helpers referenced by hand-written schema SQL under `rls.helpersProfile: "minimal"` (and invalidates the generate cache when those files change), detects legacy single-file policies under custom `rls.schema` directories, and resolves `rls.tables` identically in `betterSupabase()` validation and emission.
