---
"permdock": minor
---

`resource(…, { audit: { reads: "logged", purposes } })` logs every read of a row with its purpose. Generated RLS writes no `select` policy for such a resource and reads it through `permdock_read_<resource>(p_permission, p_ids, p_purpose)`, which writes one `permdock_read_audit` row per record. A `select` grant with `purpose` compiles there, and break-glass reads go through the same function with `break_glass = true`. `rls.readAudit` sets the review permission and the retention. In process, a granted decision on such a row carries `audit: "read"` on its decision event. `rls verify` checks the function against `permitted_<resource>_rows`, and doctor PD162 flags a `select` policy a migration adds.

The catalog (`version: 2`) gains an optional resource field, `audit`. The decision event (`v1`) gains an optional field, also named `audit`.
