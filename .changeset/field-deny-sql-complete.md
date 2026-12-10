---
"permdock": patch
---

A deny that names `fields` no longer marks its permission as having row conditions, so the catalog keeps `rowConditions: false` and better-supabase keeps the key `sqlComplete`. Such a deny never refuses a whole row, and `rls.fieldWrites` and `rls.fieldViews` enforce it on the columns.
