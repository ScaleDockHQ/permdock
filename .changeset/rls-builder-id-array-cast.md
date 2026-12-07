---
"permdock": patch
---

`rlsPolicies({ idSet: 'id-array' })` writes `col = any((select permitted_<scope>_id_array(k))::uuid[])`. It wrote `any((select ...))` without the cast, which Postgres parses as `= any (subquery)`: the same hashed filter as `in (select ...)` that doctor PD146 reports, and a type error at run time. The new `idType` option sets the cast for a scope whose ids are not `uuid`, and the storage preset casts the array to `text[]` outside the subquery.
