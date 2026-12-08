---
"permdock": patch
---

`--db-url-stdin` help names `$DATABASE_URL` and `$SUPABASE_DB_URL` only on the commands that read them (`rls measure`, `powersync verify`, `rls import` without `--sql`, `rls verify` with `--introspect`, `--tree` or `--shadow`); `rls check`, `rls report`, `doctor` and `generate` connect only with a flag.
