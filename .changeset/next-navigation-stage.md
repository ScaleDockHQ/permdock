---
"permdock": minor
---

`getPermDock`, `getPermission`, `getPermissions` and `requirePermission` from `permdock/next` take `stage: 'prefetch' | 'navigation'`. The adapter awaits `prefetch()` or `navigation()` from `next/cache` before it resolves the subject, which keeps the check out of the App Shell or out of every prefetch. It needs Next.js 16.4 with Cache Components and throws inside a cached scope.
