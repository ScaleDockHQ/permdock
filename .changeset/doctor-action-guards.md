---
"permdock": minor
---

`permdock.config.ts` takes `doctor.actionGuards`, a list of the app's own functions that check a permission before a Server Action runs. Doctor PD116 passes an export that calls one, so an app that wraps its actions in its own guard no longer gets one warning per action.
