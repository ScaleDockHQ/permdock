---
"permdock": minor
---

`rls.fieldWrites: true` writes a `before` row trigger per table whose `update` or `create` grants carry `fields`: it refuses a client write that changes a column `can(permission, row, { field })` refuses with `42501` and hint `field-not-writable`, so a field-limited deny makes columns read-only on submitted rows. `testRlsParity({ fieldWrites: true })` and `rls verify` try an update per column, and doctor PD160 flags a guarded table with no trigger.
