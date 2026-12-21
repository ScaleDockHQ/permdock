---
"permdock": minor
---

`definePermDock` (`permdock/app`, `permdock/supabase`, `permdock/better-supabase`), `permdockFor` (`permdock/better-supabase`) and `versionSources` accept `staleTokens?: "check" | "refused-by-database"` so `write` and `database-write` checks can skip live version reads when `supabase.hook.staleTokens: "refuse"` is registered.

Generated RLS memo helpers read `request.jwt.claims` once per call, encode memoised sets as native Postgres array literals instead of JSONB, cache `permdock_authz_version_current()` per statement under `rls.memoLifetime: "transaction"`, memoise `permitted_<scope>_ids_by_permission` (both overloads) and `tenants_with_plan` (without casting the indexed tenant column), and use `= any(array(select ...))` in internal helpers.

`rls.tableReads` unwraps `TypeCast` literals (`'key'::text`) and recognises `AND` and `OR` combinations of unconditional tenant checks on one column.
