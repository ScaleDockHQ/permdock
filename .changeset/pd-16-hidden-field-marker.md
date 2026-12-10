---
"permdock": minor
---

`markHiddenFields(permdock, permission, row)` from `permdock/agent` and `permdock/mcp` prepares a row for a model: every field a field-level grant hides holds `HIDDEN_FIELD` (`{ hidden: true }`) instead of being dropped, so the model can say the value was withheld rather than empty. A row the subject may not read is `null`. `isHiddenField` recognises the marker after a JSON round trip.
