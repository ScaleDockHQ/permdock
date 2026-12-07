---
"permdock": patch
---

Doctor PD116 passes a Server Action that checks its permission through a helper declared in the same module, such as a local `authorize(id)` that calls `requirePermission`. A guard in a helper declared after an unguarded export no longer counts for that export.
