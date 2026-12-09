---
"permdock": minor
---

`clock.now()`, `clock.after(duration)` and `clock.before(duration)` compare a `date-time` or `date` column with the decision clock, so "cancel until 24 hours before the start" and "retain until a row date" are conditions: portable to `where()`, Drizzle, Kysely, Prisma, snapshots and RLS (`now() + interval '24 hours'`). `permdock rls import` reads `col > now() + interval '1 day'` back as a clock condition instead of `opaque()`, a reversed `now() < col` comparison now keeps its direction, doctor PD160 flags a clock comparison without a leading index, grants carry `clock: true` in snapshots and catalogs (optional fields), and `testRlsParity` takes `now`.
