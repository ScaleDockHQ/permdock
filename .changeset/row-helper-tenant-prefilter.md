---
"permdock": patch
---

`permitted_<resource>_rows(p_permission)` from `rls.rowHelpers` reads only the tenants where the caller holds the permission, through the index on the tenant column, when every allow of the permission comes through a role at the root scope. A permission also held through a global role reads that way for a caller without a global grant. It used to scan every tenant's rows; the rows returned are the same. On 1M rows across 500 organizations a consumer measured the helper for a 25,000-row organization fall from 61,670 to 1,920 shared buffers (#417). Run `permdock rls generate` to pick it up.
