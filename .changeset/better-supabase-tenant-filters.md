---
"permdock": minor
---

`authorizationProvider` takes a `tenantFilters` option that lists the tenant-pure permission helpers with their tenant argument, so the better-supabase 0.98.0 doctor checks the policies that call them. The examples and tests now run better-supabase 0.98.0; the peer floor stays 0.87.0.
