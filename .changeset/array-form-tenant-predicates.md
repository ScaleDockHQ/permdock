---
"permdock": patch
---

The better-supabase provider's `functions.canIn` template, `permdock codemod bsb-access-tags` and the approval policies table's member check now write `col = any(array(select ...))` instead of `col in (select ...)`. Postgres runs the helper once and uses the tenant column's index, and doctor PD146 no longer reports the SQL PermDock writes. Regenerate the better-supabase policies to pick it up.
