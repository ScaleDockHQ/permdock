---
"permdock": minor
---

`createPermDock` from `permdock/next` and `requirePermission` take `interrupts: 'not-found'`, which answers a denial with `notFound()` in place of `unauthorized()` and `forbidden()`. Use it when `experimental.authInterrupts` is off, or when a denied page must look like a missing one. The default is unchanged.
