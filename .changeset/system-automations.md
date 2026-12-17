---
"permdock": minor
---

`AutomationMode` adds `"system"`, which runs as a `kind: "service"` principal holding the record's `roles` narrowed to its `operations` with no live publisher check. `createPermDock` in `permdock/workflow` accepts `"system"` records only when `systemAutomations: true` is set; otherwise they deny.
