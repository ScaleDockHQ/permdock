---
"permdock": minor
---

`permdock rls check --db-url-stdin` and `--local` also create each policy against the database in a transaction they roll back, and report the Postgres error for every policy it refuses.
