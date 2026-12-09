---
"permdock": minor
---

Qualified custom-role grants for data-defined record types. A resource declares `qualifier: { field: "objectType" }`, and a custom-role grant may carry `qualifier: "horse"`, which ANDs `objectType = 'horse'` into the ceiling grant it inherits, so a tenant-defined type gets its own access rules without a code change. The permission stays a code reference; only the narrowing value is data.

- `getPermDock` takes `qualifiers`, a `QualifierSource` (`known({ resource, tenant, values })`); `memoryQualifierSource` is the in-process default and `testQualifierSource` the conformance runner. A value the source does not know, a throw, or no source drops the grant as `unknown-qualifier`, reported on `on('auth')` and in `explain()` (`trace.skipped` with `why: 'unknown-qualifier'`).
- `resolveCustomRole`, `validateCustomRole`, `parseCustomRoleEntry`, `decideCustomRole`, `snapshotFor` and `customRoleRecord` take `qualifiers`, a `(resource, value, tenant) => boolean` check. A qualified holding never hands out its permission.
- Generated RLS (`database` mode): `custom_role_permissions.qualifier`, the unique index `custom_role_permissions_nnd_q_key`, `rls.qualifiers.<resource>: { table, column, tenant? }`, the helper `permitted_<resource>_qualifiers(p_grant)` and an InitPlan pair test ORed into each ceiling allow's policy. The save functions store qualified entries and refuse an unknown value with `unknown-qualifier`. `rls verify` fixtures may export `qualifiers`. `jwt` mode, `rls.customRoles.from` and the by-id writers refuse a qualified resource for now.
- `catalog-v2.json` gains an optional `qualifier` on permissions (still `version: 2`); `permdock diff` reports `qualifier-removed` as breaking. Snapshots carry a qualified grant as an ordinary grant with its `where`, so Snapshot stays `v: 3`.

Nothing changes for a policy that declares no qualifier.
