---
"permdock": patch
---

Changed output: a `chain` approval decider with `active` now walks past an inactive manager instead of stopping at them, so the managers above still decide. The inactive manager and their covers still decide nothing. `active` can also read an end date column through `endsOn`, with an optional `timeZone` (UTC by default), so a manager whose end date has passed no longer decides. The docs now say that a decider's `resource` must match the name in a cover's `resources` exactly.
