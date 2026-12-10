---
"permdock": minor
---

`permdock rls generate`, `verify`, `migrate` and `explain` take `--field-writes`, the flag form of `rls.fieldWrites: true`. On insert, the field-writes trigger tells a column default from a client value without side effects:

- An identity or owned `serial` column is compared with the session's current value of its sequence; nothing is drawn.
- A default whose every call is immutable or stable, or a clock, random or uuid generator (`now()`, `clock_timestamp()`, `random()`, `gen_random_uuid()`, `uuidv4()`, `uuidv7()`, `uuid-ossp`'s generators), is evaluated again: a value equal to it passes as unwritten, and a column whose default gives a new value each time (`gen_random_uuid()`) that the client may not write is reset to a fresh default instead of refused.
- Any other default (`nextval` of a sequence the column does not own, an application function that allocates a number or writes a row) is never run again, so a non-null value counts as written, as before. Doctor PD166 names such a guarded column.

The definer `permdock_column_sequence_value` answers only inside a table's own `_permdock_field_writes` trigger, and the other insert helpers answer null outside a trigger, so none of them tells an RPC caller anything. Rerun `permdock generate` to pick up the new trigger body and the helpers `permdock_column_written`, `permdock_column_sequence_value` and `permdock_column_default_rerunnable`.
