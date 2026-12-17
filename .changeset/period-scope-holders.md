---
"permdock": minor
---

`permdock` adds `groups: { scope, subject }` and `subject: false` on edge relations so a period-bounded edge table without a principal column can name a scope instance as its holder (reading `member_<scope>_ids()` in RLS), and `permdock/testing` adds `testPeriodIsolation`.
