---
"permdock": patch
---

`permdock rls generate` writes faster helpers. A membership source's suspension check now reads the user and tenant tables by their key instead of scanning them for every membership. `role_permissions` gets an index on `(grant_key, effect)`, so API key and token scope checks no longer read the whole table. The custom-role version lookup compares the tenant with explicit null branches, which can use its index. Run `permdock rls generate` and apply the new SQL to get them.
