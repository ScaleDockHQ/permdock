---
"permdock": minor
---

`permdock` adds `fieldClasses` and `publicFields` on `resource()` plus action `reveals` so `permdock.pick`, `<table>_visible`, and `<table>_mask` hide classed fields unless the caller holds a revealing leaf, while `publicFields` generates `<table>_public` for anonymous reads. `permdock/ai-sdk` and `permdock/workflow` re-export `markHiddenFields`, and `permdock doctor` adds `PD169` and `PD170`.
