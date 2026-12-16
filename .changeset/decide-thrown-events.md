---
"permdock": patch
---

A `decide` or `can` whose evaluation threw, because its row or permission could not be read, now emits its decision event to `on('decision')`, `on('denied')` and the `DecisionSink`, once, like any other denial. The event's resource id is left out when reading it throws, instead of the read failing the event.
