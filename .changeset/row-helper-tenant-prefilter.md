---
"permdock": minor
---

`permitted_<resource>_rows(p_permission)` now leads a permission held only through root-scope roles (and global roles, for a caller who holds none of their keys) with `"<tenant column>" = any(array(select permitted_<root>_ids_by_permission(p_permission, true)))`, so Postgres reads the rows through the tenant column's index instead of every tenant's rows. The set it returns is unchanged; regenerate the SQL to pick it up.
