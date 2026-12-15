---
"permdock": patch
---

`permdock/drizzle` keeps a row whose array column holds a `null` under a negated `contains`, as `can()` does: the element test now reads `coalesce(value = any(column), false)`.
