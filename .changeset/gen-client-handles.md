---
"permdock": minor
---

`permdock gen --kind client` writes `client.ts`: the permission tree as plain handles with `key`, `resource`, `action`, `scope` and `kind`, typed with the rows of `types.ts`. A client component that imports it in place of the `definePermissions` module ships no row schema, validator library or policy.
