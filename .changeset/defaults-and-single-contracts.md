---
"permdock": minor
---

Retire per-decider `rls.approvals.deciders[].chain` (`PD163` is now an error; configure the chain on `rls.approvals.managers.chain` instead). Share `supabaseClientSources` and `lazySupabaseSources` across `permdock/supabase` and `permdock/better-supabase`, defaulting `customRolesRead` to `"held"` and unifying `maxStaleMs`. Fix `definePermDock(...).next()` so `authorization` holds `authorizationHooks` and `authorizer` holds the decision gate. Default `authorizationProvider` metadata (`tables`, `sharedFunctions`, `tenantFilters`, `roleIn`, and `personas: "roles"`) and `doctor.cwd`. Add single-owner `nativeRefresh` options (`sessionOwner`, `versionSource`, `onSignOut`) and opt-in `RlsRealtimeTopic.persist` RLS policy generation.
