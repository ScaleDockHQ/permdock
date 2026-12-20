---
"permdock": patch
---

`getPermDock`, `validateCustomRole` and `assignableRoles` spend less time resolving custom roles, especially when a role picker loads every role in a tenant.
