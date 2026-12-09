---
"permdock": minor
---

Added `permdock.within(scope, id)`, a derived instance that selects one instance of any declared non-root scope inside the active tenant, so a member who holds only a `legal_entity`, `branch` or `site` membership passes a row-less page guard for their own instance. Ancestors come from the held membership, never from the argument. `team(id)` stays as `within` for the second scope. It is also on `fromSnapshot(...)`, as `snapshotFor(policy, user, { within: { scope, id } })` (keeps only the memberships inside that instance) and as `requirePermission(permission, data, { within })` in `permdock/next`. The snapshot format is unchanged. `PermDock` gains a second type parameter for the scope names (default `string`).

Changed output: `rls.tables.<table>.via` also takes a list of one to four hops, nearest parent first, written as a chain of `permitted_<parent>_ids` helpers that still run once per statement. A lone object keeps its output. Index suggestions and doctor `PD105` cover every hop's column.

Docs: a recipe for "org-wide unless restricted" record rules on the scopes page.
