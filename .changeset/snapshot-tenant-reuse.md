---
"permdock": patch
---

`tenant()` and `team()` on an instance built with `fromSnapshot` reuse the expanded snapshot instead of parsing and expanding it again. On a CentraKit-size policy a call takes 0.003 ms instead of 3 ms, which matters for a navigation that scopes the instance once per permission check. Building a snapshot is about a third faster, because its type-level table no longer hashes a decision token for every permission.
