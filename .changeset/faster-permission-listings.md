---
"permdock": patch
---

`grantedPermissions`, `grantedPermissionSets` and `grantedKeySets` list permissions faster for people who belong to many tenants. They reuse a grant index on the request instance and check expiry on each call.
