---
"permdock": minor
---

Raise the run-ticket `binding.tools` limit from 64 to 256 in `signRunTicket`, `parseRunTicket`, `startRun` (`permdock/workflow`) and `schemas/run-v1.json`, so agent runs with provider-side deferred tool catalogues can list every permitted tool under an `agent` actor.
