---
"permdock": minor
---

`getPermDock` takes `signal`, which the membership and version sources receive as `context.signal`. `permdock/next` passes React's `cacheSignal()`, so a source that hands it to `fetch` or its database client stops reading once the render that asked ended. The instance cache ignores the signal when it keys an instance.
