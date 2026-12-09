---
"permdock": minor
---

`permdock rls generate`, `verify`, `migrate` and `explain` take `--field-writes`, the flag form of `rls.fieldWrites: true`. On insert, the field-writes trigger no longer mistakes a column default for a client value: an identity or `serial` column filled from its sequence, and a column whose default gives the same value twice (such as `now()`), pass as unwritten. A column with a volatile default (`gen_random_uuid()`, `clock_timestamp()`) that the client may not write is reset to a fresh default instead of refused, so an insert that leaves it out succeeds and a client value never lands. Rerun `permdock generate` to pick up the new trigger body and the helpers `permdock_column_written` and `permdock_column_sequence_value`.
