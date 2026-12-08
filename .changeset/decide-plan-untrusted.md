---
"permdock": minor
---

`decidePlan(permdock, operations, calls, { untrusted: true })` decides every step with `DecideOptions.untrusted`, so an approval policy with `untrusted: true` answers a plan as it answers the calls of a run that has read outside content. `DecidePlanOptions` is the type of the new argument.
