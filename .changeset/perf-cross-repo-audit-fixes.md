---
"permdock": patch
---

Improve Postgres RLS SQL, CLI cache, adapter lookup and core runtime performance:

- `permdock/cli` emits single-scan `setIds` helpers when custom roles are configured, adds a covering index on `custom_role_compiled (tenant_id, role, scope) include (scope_id, grant_keys)` with indexable `union all` equality lookups, adds a covering ancestor index on `permdock_closure` without casting the indexed column, lifts `storage.objects` read policies under custom roles and multi-role grants, compacts `permission_keys` with `pg_catalog.unnest` and delegates one-argument `permitted_*_permission_keys` overloads to the two-argument helper.
- `permdock/cli` bounds in-memory SQL AST caching with LRU eviction, packs warm `sql-facts` entries into one `manifest.json` per kind with a stat fast path, extracts compact policy and table facts in `doctor` and lazy-loads the `generate` execution pipeline so `permdock generate --help` stays fast.
- `permdock/openapi` replaces the linear route scan in `operationPermissions.forRequest()` with a per-method segment trie; `permdock/mcp` caches derived scopes per policy object on `policy.index.mcpScopes`.
- `permdock` caches scope-tuple evaluation outcomes in `filter()` for unconditional role grants and pre-indexes custom roles by tenant and name in `snapshotFor()`.
