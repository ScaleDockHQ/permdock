---
"permdock": patch
---

`permdock rls` leaves a `null` out of an `in` or `notIn` list, as `can()` does, so `notIn: [null]` no longer turns every row's answer unknown, and an empty `and` compiles to `true` instead of invalid SQL.
