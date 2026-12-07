---
"permdock": minor
---

Write hand-written RLS policies from the database types, and check them per persona.

- `permdock/rls` adds `rlsPolicies<Database>()`, a typed builder for `--helpers-only` projects. It checks tables, columns and values against the generated database types, escapes every identifier and literal, wraps `auth.uid()` and the helpers in scalar subqueries, and matches tenants with `= any(array(select ...))`. The output passes `permdock doctor`.
- Six presets build common tables: `ownerOnly`, `tenantMember`, `tenantRole`, `publicReadTenantWrite`, `softDeleteTenant` and `storageTenantFolder`, which reads the first path segment with `split_part`.
- `rls.verify.personas` declares named actors, `'anonymous'` included. `rls verify` runs every fixture as each persona, checks the outcomes a fixture states under `personas`, and prints the access matrix.
