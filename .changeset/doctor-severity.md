---
"permdock": minor
---

`permdock.config.ts` takes `doctor.severity`, which sets the severity of one doctor check by code (`"off"` skips it, `"info"`, `"warning"` or `"error"` replaces it), and `permdock doctor --ignore <code or group>` without a `:` skips those checks for one run.
