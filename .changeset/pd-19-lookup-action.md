---
"permdock": minor
---

A `lookup` action shows a record's key and label without reading the record, for pickers. It is read-only by default, so a `readOnly` actor, a contact and a read-only credential reach it. `rls generate` adds no table policy for a `lookup` grant and writes an owner-rights `<table>_lookup` view with only the columns its `fields` list, for the rows a lookup allow reaches and no lookup deny matches. A `lookup` allow without `fields` warns, because it shows every column. `rls verify` and `testRlsParity` read a `lookup` fixture back from the view. Apply the generated migration to get the view.
