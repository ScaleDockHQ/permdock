---
"permdock": minor
---

`<Protected deferred>` reads the decision through `useDeferredValue`, so a flip to granted renders in a transition and can animate inside `<ViewTransition>`. Only a flip to granted waits: a flip to denied, pending or approval shows at once, so a suspended transition never keeps granted content on screen after a revoke.
