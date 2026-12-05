---
"permdock": patch
---

`permdock.grantedPermissions()` builds the subject's grants once per instance, so listing the permissions of many tenants on one request no longer rebuilds every tenant's grants for each call.
