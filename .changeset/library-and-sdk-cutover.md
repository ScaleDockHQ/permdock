---
"permdock": minor
---

Forward `clients` and `onSourceCall`, expose `permdockFor`, and add `customRolesRead: "held"` on `definePermDock` (`permdock/better-supabase`). Classify `workflowSdkWaiter().wake()` errors with bounded retries, parse flat `DB_URL` lines in `local-stack`, support internal route inventories in `permdock/openapi`, and generate restrictive read-only actor policies on `approval_delegations` under `rls.readOnlyActors`. Breaking: `authorizer` now defaults omitted agent `readOnly` to `true` (fail-closed) and drops the legacy peer-floor type cast.
