---
"permdock": minor
---

`permdock` adds `tenant.settings.<key>` condition references (usable as `cap.max`, backed in process by `tenantSettings` / `memoryTenantSettingsSource` and in SQL by `rls.settings`; an unset setting takes the approval branch), `rls.approvals.grants: true` to compile approval grants against the generated approval store, and `explainApprovalPolicy({ ..., call })` to report which band a proposed call falls in.
