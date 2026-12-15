---
"permdock": minor
---

`toOcsf` and `accessToOcsf` write OCSF 1.10.0. An event an AI agent caused also carries `ai_status` with the permission result, and `delegation.scopes` with the OAuth scopes of the key it acted with.

`ocsfAttestor` in `permdock/server` signs OCSF events with the `record_integrity` profile and links each one to the event before it. `verifyOcsfChain` reports the first changed, removed or reordered event.
